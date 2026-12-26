//! Retention Ebene 1 (#76): disposable follow-up rows.
//!
//! Maintainer decision D5 (2026-12-16): Ebene 1 is enabled by default and
//! deletes only redundant follow-up rows — never pending queue/inbox rows,
//! never active user content. Every batch is capped by [`SWEEP_BATCH`];
//! leftovers are picked up by the next tick. The in-server tick additionally
//! sweeps stale `assistant_draft` rows (crashed streaming turns); offline/CLI
//! prune never deletes drafts (`include_drafts = false`).
//!
//! Audit rows are payload-free: only the count summary JSON, never ids or
//! message text. `sandbox_uids` and workspace files are never touched.

use crate::config::RetentionConfig;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Per-table batch cap for one sweep pass/tick.
pub const SWEEP_BATCH: u32 = 1000;
/// Stale draft cutoff for the in-server sweep only (D4).
pub const STALE_DRAFT_MS: i64 = 24 * 60 * 60 * 1000;
/// Background sweep interval in the server path.
pub const SWEEP_INTERVAL_SECS: u64 = 60 * 60;

/// Payload-free per-category counts for dry-run reports and apply results.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepCounts {
    pub queue: u64,
    pub inbox_delivered: u64,
    pub inbox_orphans: u64,
    pub permission_requests: u64,
    pub question_forms: u64,
    pub handoffs: u64,
    pub compactions: u64,
    pub drafts: u64,
    pub automations_terminal_paused: u64,
    pub automations_deleted: u64,
}

impl SweepCounts {
    pub fn total(&self) -> u64 {
        self.queue
            + self.inbox_delivered
            + self.inbox_orphans
            + self.permission_requests
            + self.question_forms
            + self.handoffs
            + self.compactions
            + self.drafts
            + self.automations_terminal_paused
            + self.automations_deleted
    }
}

/// True when `table` has `column`; used by read-only dry-run against databases
/// created before #76's columns existed.
pub(crate) fn table_has_column(
    conn: &Connection,
    table: &str,
    column: &str,
) -> Result<bool, String> {
    let sql = format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)");
    conn.query_row(&sql, params![column], |row| row.get(0))
        .map_err(|error| error.to_string())
}

fn queue_terminal_expr(conn: &Connection) -> Result<&'static str, String> {
    if table_has_column(conn, "session_queue", "delivered_at")? {
        Ok("COALESCE(delivered_at, created_at)")
    } else {
        Ok("created_at")
    }
}

fn scalar(conn: &Connection, sql: &str, cutoff: i64) -> Result<u64, String> {
    conn.query_row(sql, params![cutoff], |row| row.get::<_, i64>(0))
        .map(|value| value.max(0) as u64)
        .map_err(|error| error.to_string())
}

fn scalar_no_params(conn: &Connection, sql: &str) -> Result<u64, String> {
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map(|value| value.max(0) as u64)
        .map_err(|error| error.to_string())
}

fn disposable_cutoff(retention: &RetentionConfig, now: i64) -> i64 {
    now - i64::from(retention.disposable.days) * 24 * 60 * 60 * 1000
}

const ORPHAN_AUTOMATION_WHERE: &str =
    "NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = automations.session_id)
     AND (status = 'active'
          OR claim IS NOT NULL
          OR lease_until IS NOT NULL
          OR (status = 'paused' AND retry_at IS NOT NULL))";

/// #76 review: terminal cleanup must never delete a durable user-initiated
/// pause (`last_outcome='paused'`). Only finished `done` automations and
/// system-terminal-paused orphans (session gone, outcome not `paused`) are
/// freed after the disposable period; user pauses stay until the user
/// explicitly deletes/resumes them.
const TERMINAL_AUTOMATION_WHERE: &str = "(status = 'done'
      OR (status = 'paused'
          AND COALESCE(last_outcome, '') != 'paused'
          AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = automations.session_id)))
     AND retry_at IS NULL AND claim IS NULL AND lease_until IS NULL
     AND updated_at < ?1";

/// Dry-run enumeration of Ebene-1 candidates; performs no writes at all.
pub fn disposable_candidates(
    store: &Store,
    retention: &RetentionConfig,
    now: i64,
) -> Result<SweepCounts, String> {
    if !retention.disposable.enabled {
        return Ok(SweepCounts::default());
    }
    let cutoff = disposable_cutoff(retention, now);
    let draft_cutoff = now - STALE_DRAFT_MS;
    let conn = store.lock();
    let queue_expr = queue_terminal_expr(&conn)?;
    let counts = SweepCounts {
        queue: scalar(
            &conn,
            &format!(
                "SELECT COUNT(*) FROM session_queue
                  WHERE status IN ('delivered','cancelled') AND {queue_expr} < ?1"
            ),
            cutoff,
        )?,
        inbox_delivered: scalar(
            &conn,
            "SELECT COUNT(*) FROM session_inbox WHERE status = 'delivered' AND created_at < ?1",
            cutoff,
        )?,
        inbox_orphans: scalar_no_params(
            &conn,
            "SELECT COUNT(*) FROM session_inbox
              WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = session_inbox.session_id)",
        )?,
        permission_requests: scalar(
            &conn,
            "SELECT COUNT(*) FROM permission_requests
              WHERE status != 'pending'
                AND COALESCE(answered_at, expires_at, created_at) < ?1",
            cutoff,
        )?,
        question_forms: scalar(
            &conn,
            "SELECT COUNT(*) FROM question_forms
              WHERE status != 'pending'
                AND COALESCE(answered_at, expires_at, created_at) < ?1",
            cutoff,
        )?,
        handoffs: scalar(
            &conn,
            "SELECT COUNT(*) FROM handoff_items
              WHERE status = 'handled' AND handled_at IS NOT NULL AND handled_at < ?1",
            cutoff,
        )?,
        compactions: scalar_no_params(
            &conn,
            "SELECT COUNT(*) FROM session_compactions c
              WHERE EXISTS (
                SELECT 1 FROM session_compactions n
                 WHERE n.session_id = c.session_id
                   AND (n.created_at, n.upto_message_id, n.rowid)
                       > (c.created_at, c.upto_message_id, c.rowid))",
        )?,
        drafts: scalar(
            &conn,
            "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft' AND created_at < ?1",
            draft_cutoff,
        )?,
        automations_terminal_paused: scalar_no_params(
            &conn,
            &format!("SELECT COUNT(*) FROM automations WHERE {ORPHAN_AUTOMATION_WHERE}"),
        )?,
        automations_deleted: scalar(
            &conn,
            &format!("SELECT COUNT(*) FROM automations WHERE {TERMINAL_AUTOMATION_WHERE}"),
            cutoff,
        )?,
    };
    Ok(counts)
}

/// Apply one capped Ebene-1 sweep pass. `include_drafts` must be `true` only
/// for the in-server tick; offline/CLI prune passes `false` and never touches
/// drafts (its dry-run/candidate report still counts them for visibility).
pub fn sweep_disposable(
    store: &Store,
    retention: &RetentionConfig,
    now: i64,
    include_drafts: bool,
) -> Result<SweepCounts, String> {
    if !retention.disposable.enabled {
        return Ok(SweepCounts::default());
    }
    let cutoff = disposable_cutoff(retention, now);
    let draft_cutoff = now - STALE_DRAFT_MS;
    let batch = i64::from(SWEEP_BATCH);
    let mut counts = SweepCounts::default();
    let terminal_ids: Vec<(String, String)>;
    {
        let conn = store.lock();
        let queue_expr = queue_terminal_expr(&conn)?;
        counts.queue = conn
            .execute(
                &format!(
                    "DELETE FROM session_queue WHERE id IN (
                       SELECT id FROM session_queue
                        WHERE status IN ('delivered','cancelled') AND {queue_expr} < ?1
                        ORDER BY {queue_expr}, id LIMIT ?2)"
                ),
                params![cutoff, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.inbox_delivered = conn
            .execute(
                "DELETE FROM session_inbox WHERE id IN (
                   SELECT id FROM session_inbox
                    WHERE status = 'delivered' AND created_at < ?1
                    ORDER BY created_at, id LIMIT ?2)",
                params![cutoff, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.inbox_orphans = conn
            .execute(
                "DELETE FROM session_inbox WHERE id IN (
                   SELECT i.id FROM session_inbox i
                    WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = i.session_id)
                    ORDER BY i.created_at, i.id LIMIT ?1)",
                params![batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.permission_requests = conn
            .execute(
                "DELETE FROM permission_requests WHERE id IN (
                   SELECT id FROM permission_requests
                    WHERE status != 'pending'
                      AND COALESCE(answered_at, expires_at, created_at) < ?1
                    ORDER BY COALESCE(answered_at, expires_at, created_at), id LIMIT ?2)",
                params![cutoff, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.question_forms = conn
            .execute(
                "DELETE FROM question_forms WHERE id IN (
                   SELECT id FROM question_forms
                    WHERE status != 'pending'
                      AND COALESCE(answered_at, expires_at, created_at) < ?1
                    ORDER BY COALESCE(answered_at, expires_at, created_at), id LIMIT ?2)",
                params![cutoff, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.handoffs = conn
            .execute(
                "DELETE FROM handoff_items WHERE id IN (
                   SELECT id FROM handoff_items
                    WHERE status = 'handled' AND handled_at IS NOT NULL AND handled_at < ?1
                    ORDER BY handled_at, id LIMIT ?2)",
                params![cutoff, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        counts.compactions = conn
            .execute(
                "DELETE FROM session_compactions WHERE id IN (
                   SELECT c.id FROM session_compactions c
                    WHERE EXISTS (
                      SELECT 1 FROM session_compactions n
                       WHERE n.session_id = c.session_id
                         AND (n.created_at, n.upto_message_id, n.rowid)
                             > (c.created_at, c.upto_message_id, c.rowid))
                    ORDER BY c.created_at, c.upto_message_id, c.rowid LIMIT ?1)",
                params![batch],
            )
            .map_err(|error| error.to_string())? as u64;
        if include_drafts {
            counts.drafts = conn
                .execute(
                    "DELETE FROM messages WHERE id IN (
                       SELECT id FROM messages
                        WHERE role = 'assistant_draft' AND created_at < ?1
                        ORDER BY id LIMIT ?2)",
                    params![draft_cutoff, batch],
                )
                .map_err(|error| error.to_string())? as u64;
        }
        // #76: an orphaned automation is terminal-paused once instead of
        // being revived every hour by `revive_paused` (retry_at becomes NULL).
        counts.automations_terminal_paused =
            conn.execute(
                &format!(
                    "UPDATE automations
                        SET status = 'paused', retry_at = NULL, claim = NULL,
                            lease_until = NULL, last_outcome = 'skipped', updated_at = ?1
                      WHERE id IN (
                        SELECT id FROM automations
                         WHERE {ORPHAN_AUTOMATION_WHERE}
                         ORDER BY id LIMIT ?2)"
                ),
                params![now, batch],
            )
            .map_err(|error| error.to_string())? as u64;
        terminal_ids = {
            let mut statement = conn
                .prepare(
                    "SELECT id, username FROM automations
                      WHERE (status = 'done'
                        OR (status = 'paused'
                            AND COALESCE(last_outcome, '') != 'paused'
                            AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = automations.session_id)))
                        AND retry_at IS NULL AND claim IS NULL AND lease_until IS NULL
                        AND updated_at < ?1
                      ORDER BY updated_at, id LIMIT ?2",
                )
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![cutoff, batch], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            rows
        };
    }
    // The terminal delete rechecks and cleans history/inbox/event rows/KV in
    // its own immediate transaction; never hold `store.lock()` across it.
    for (id, username) in terminal_ids {
        if store.delete_terminal_automation(&id, &username, cutoff)? {
            counts.automations_deleted += 1;
        }
    }
    if counts.total() > 0 {
        let detail = serde_json::to_string(&counts).unwrap_or_else(|_| "{}".to_string());
        store.audit_best_effort("system", "retention.prune", &detail, None);
    }
    Ok(counts)
}

/// Count stale drafts without deleting them (offline prune report).
pub fn stale_draft_count(store: &Store, now: i64) -> Result<u64, String> {
    let cutoff = now - STALE_DRAFT_MS;
    let conn = store.lock();
    scalar(
        &conn,
        "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft' AND created_at < ?1",
        cutoff,
    )
}

/// One in-server sweep tick, independent of `automations.enabled`.
pub fn run_server_sweep(
    store: &Store,
    retention: &RetentionConfig,
    now: i64,
) -> Result<SweepCounts, String> {
    sweep_disposable(store, retention, now, true)
}

/// Start the hourly retention sweeper in the server serve path. It is
/// independent of `automations.enabled` and error-isolated per tick.
pub fn spawn_sweeper(
    store: Arc<Store>,
    config: Arc<crate::config::Config>,
    shutdown: Arc<AtomicBool>,
) {
    if !config.retention.disposable.enabled {
        return;
    }
    let retention = config.retention.clone();
    if let Err(error) = std::thread::Builder::new()
        .name("hans-retention".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                if let Err(error) = run_server_sweep(&store, &retention, now_ms()) {
                    eprintln!("hans: retention sweep failed: {error}");
                }
                let mut remaining = SWEEP_INTERVAL_SECS;
                while remaining > 0 && !shutdown.load(Ordering::Relaxed) {
                    let step = remaining.min(2);
                    std::thread::sleep(Duration::from_secs(step));
                    remaining -= step;
                }
            }
        })
    {
        eprintln!("hans: cannot start retention sweeper: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{validate_config, Config};
    use serde_json::json;

    pub(crate) fn fixture(name: &str) -> (std::path::PathBuf, Config, Store) {
        let dir = std::env::temp_dir().join(format!(
            "hans-retention-{name}-{}-{}",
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
        });
        let config = validate_config(&raw, "test").unwrap();
        let store = Store::open(&config.db).unwrap();
        (dir, config, store)
    }

    #[test]
    fn secure_delete_is_enabled() {
        let (dir, _config, store) = fixture("secure-delete");
        let mode: i64 = store
            .lock()
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn disposable_matrix_never_touches_pending_or_offline_drafts() {
        let (dir, config, store) = fixture("matrix");
        let session = store.create_session("alice", "s").unwrap();
        let now = now_ms();
        let old = now - 40 * 24 * 60 * 60 * 1000;
        {
            let conn = store.lock();
            let seal = |text: &str| store.crypto().encrypt("alice", text).unwrap();
            // Queue: pending old must survive; delivered old goes; recent stays.
            for (id, status, created, delivered) in [
                ("q_pending_old", "pending", old, None),
                ("q_delivered_old", "delivered", old, Some(old)),
                ("q_delivered_new", "delivered", old, Some(now)),
            ] {
                conn.execute(
                    "INSERT INTO session_queue (id, username, session_id, text, model, status, created_at, delivered_at)
                     VALUES (?1, 'alice', ?2, ?3, NULL, ?4, ?5, ?6)",
                    params![id, session.id, seal("secret"), status, created, delivered],
                )
                .unwrap();
            }
            // Inbox: delivered old, pending old (survives), orphan (goes).
            for (id, sid, status, created) in [
                ("i_delivered_old", session.id.as_str(), "delivered", old),
                ("i_pending_old", session.id.as_str(), "pending", old),
                ("i_orphan", "missing-session", "pending", now),
            ] {
                conn.execute(
                    "INSERT INTO session_inbox (id, username, session_id, automation_id, text, metadata, status, created_at)
                     VALUES (?1, 'alice', ?2, 'a', ?3, NULL, ?4, ?5)",
                    params![id, sid, seal("inbox"), status, created],
                )
                .unwrap();
            }
            // Gates: finished old go, pending old stays.
            for (table, id, status, answered) in [
                ("permission_requests", "p_pending", "pending", None),
                ("permission_requests", "p_answered", "answered", Some(old)),
                ("question_forms", "f_pending", "pending", None),
                ("question_forms", "f_expired", "expired", Some(old)),
            ] {
                let sql = if table == "permission_requests" {
                    "INSERT INTO permission_requests (id, username, session_id, tool, detail, status, expires_at, created_at, answered_at)
                     VALUES (?1, 'alice', ?2, 't', ?3, ?4, NULL, ?5, ?6)"
                } else {
                    "INSERT INTO question_forms (id, username, session_id, tool_call_id, fields, status, answers, expires_at, created_at, answered_at)
                     VALUES (?1, 'alice', ?2, NULL, ?3, ?4, NULL, NULL, ?5, ?6)"
                };
                conn.execute(
                    sql,
                    params![id, session.id, seal("{}"), status, old, answered],
                )
                .unwrap();
            }
            // Handoffs: handled old go, pending stays.
            for (id, status, handled) in [
                ("h_pending", "pending", None),
                ("h_handled", "handled", Some(old)),
            ] {
                conn.execute(
                    "INSERT INTO handoff_items (id, username, session_id, rule_id, tool, sealed_detail, status, created_at, handled_at)
                     VALUES (?1, 'alice', ?2, 'r', 't', ?3, ?4, ?5, ?6)",
                    params![id, session.id, seal("{}"), status, old, handled],
                )
                .unwrap();
            }
            // Compactions: only the newest per session survives.
            for (id, created) in [("c_old", old), ("c_new", old + 1)] {
                conn.execute(
                    "INSERT INTO session_compactions (id, session_id, username, summary, upto_message_id, idempotency_key, created_at)
                     VALUES (?1, ?2, 'alice', ?3, 1, ?1, ?4)",
                    params![id, session.id, seal("summary"), created],
                )
                .unwrap();
            }
            // Automations: orphan active gets terminal-paused; done old deleted.
            conn.execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, created_at, updated_at)
                 VALUES ('a_orphan', 'alice', 'gone', '', '{}', '{}', 'UTC', 'active', ?1, ?1, ?1)",
                params![old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, created_at, updated_at)
                 VALUES ('a_done_old', 'alice', ?1, '', '{}', '{}', 'UTC', 'done', ?2, ?2, ?2)",
                params![session.id, old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, created_at, updated_at)
                 VALUES ('a_active_live', 'alice', ?1, '', '{}', '{}', 'UTC', 'active', ?2, ?2, ?2)",
                params![session.id, old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, last_outcome, created_at, updated_at)
                 VALUES ('a_user_paused', 'alice', ?1, '', '{}', '{}', 'UTC', 'paused', ?2, 'paused', ?2, ?2)",
                params![session.id, old],
            )
            .unwrap();
        }
        // Drafts old + recent via the normal message path, then age them.
        for (content, age) in [("old draft", old), ("recent draft", now - 1000)] {
            store
                .add_message(
                    &session.id,
                    "alice",
                    crate::db::NewMessage {
                        role: "assistant_draft",
                        content,
                        ..Default::default()
                    },
                )
                .unwrap();
            store
                .lock()
                .execute(
                    "UPDATE messages SET created_at = ?1 WHERE role = 'assistant_draft' AND content = ?2",
                    params![age, store.crypto().encrypt("alice", content).unwrap()],
                )
                .unwrap();
        }

        let counts = disposable_candidates(&store, &config.retention, now).unwrap();
        assert_eq!(counts.queue, 1);
        assert_eq!(counts.inbox_delivered, 1);
        assert_eq!(counts.inbox_orphans, 1);
        assert_eq!(counts.permission_requests, 1);
        assert_eq!(counts.question_forms, 1);
        assert_eq!(counts.handoffs, 1);
        assert_eq!(counts.compactions, 1);
        assert_eq!(counts.drafts, 1);
        assert_eq!(counts.automations_terminal_paused, 1);
        assert_eq!(counts.automations_deleted, 1);

        // Offline/CLI apply never deletes drafts.
        let applied = sweep_disposable(&store, &config.retention, now, false).unwrap();
        assert_eq!(applied.drafts, 0);
        assert_eq!(applied.queue, 1);
        assert_eq!(applied.automations_terminal_paused, 1);
        assert_eq!(applied.automations_deleted, 1);
        {
            let conn = store.lock();
            let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
            assert_eq!(
                count("SELECT COUNT(*) FROM session_queue WHERE id = 'q_pending_old'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_queue WHERE id = 'q_delivered_old'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_queue WHERE id = 'q_delivered_new'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_inbox WHERE id = 'i_pending_old'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_inbox WHERE id = 'i_delivered_old'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_inbox WHERE id = 'i_orphan'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM permission_requests WHERE id = 'p_pending'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM permission_requests WHERE id = 'p_answered'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM question_forms WHERE id = 'f_pending'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM question_forms WHERE id = 'f_expired'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM handoff_items WHERE id = 'h_pending'"),
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM handoff_items WHERE id = 'h_handled'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_compactions WHERE id = 'c_old'"),
                0
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM session_compactions WHERE id = 'c_new'"),
                1
            );
            assert_eq!(count("SELECT COUNT(*) FROM automations WHERE id = 'a_orphan' AND status = 'paused' AND retry_at IS NULL"), 1);
            assert_eq!(
                count("SELECT COUNT(*) FROM automations WHERE id = 'a_done_old'"),
                0
            );
            assert_eq!(count("SELECT COUNT(*) FROM automations WHERE id = 'a_active_live' AND status = 'active'"), 1);
            assert_eq!(count("SELECT COUNT(*) FROM automations WHERE id = 'a_user_paused' AND status = 'paused' AND last_outcome = 'paused'"), 1);
            assert_eq!(
                count("SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft'"),
                2
            );
        }

        // In-server sweep deletes only the stale draft.
        let server = run_server_sweep(&store, &config.retention, now).unwrap();
        assert_eq!(server.drafts, 1);
        let drafts: i64 = store
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE role = 'assistant_draft'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(drafts, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn compaction_tie_keeps_row_returned_by_latest_reader() {
        let (dir, config, store) = fixture("compaction-tie");
        let session = store.create_session("alice", "s").unwrap();
        let now = now_ms();
        let old = now - 40 * 24 * 60 * 60 * 1000;
        {
            let conn = store.lock();
            let seal = |text: &str| store.crypto().encrypt("alice", text).unwrap();
            for (id, upto, created) in [("cmp_a", 1, old), ("cmp_b", 5, old), ("cmp_c", 5, old)] {
                conn.execute(
                    "INSERT INTO session_compactions (id, session_id, username, summary, upto_message_id, idempotency_key, created_at)
                     VALUES (?1, ?2, 'alice', ?3, ?4, ?1, ?5)",
                    params![id, session.id, seal(id), upto, created],
                )
                .unwrap();
            }
        }
        let latest = store
            .latest_compaction(&session.id, "alice")
            .unwrap()
            .unwrap();
        assert_eq!(
            latest.id, "cmp_c",
            "reader order is created_at, upto, rowid DESC"
        );
        let candidates = disposable_candidates(&store, &config.retention, now).unwrap();
        assert_eq!(candidates.compactions, 2, "dry-run uses reader ordering");
        let applied = sweep_disposable(&store, &config.retention, now, false).unwrap();
        assert_eq!(applied.compactions, 2);
        let conn = store.lock();
        let remaining: Vec<String> = conn
            .prepare("SELECT id FROM session_compactions")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(remaining, vec!["cmp_c".to_string()]);
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }
}
