//! Retention Ebene 2 (#76): archived-only session-tree deletion (opt-in).
//!
//! Decision D5: disabled by default (`retention.sessions.enabled=false`);
//! never deletes non-archived sessions and never runs for drafts. A tree is
//! the root session plus all `parent_id` descendants of the same owner;
//! `fork_of` is provenance and not a tree edge (a fork has its own lifecycle,
//! matching `delete_session`). Every node must be archived longer than
//! `archivedDays` (`archived_at`, backfilled from `updated_at`), unpinned,
//! unshared, not paused, without shares/`shared_public`, without plugin state
//! that pins the session (an active goal or any unknown mechanism; state is
//! decrypted per owner and undecryptable rows fail closed as skip), without
//! pending queue/inbox/gates/handoffs, without
//! active or retry-paused automations, and owned by a still-configured user.
//!
//! Activity is `MAX(messages.created_at)` over the tree, not
//! `sessions.updated_at` (rename/pin would bump that). Each deleted tree is
//! one `BEGIN IMMEDIATE` transaction with a full blocker recheck, the tree
//! delete (FK cascades), and one payload-free `retention.sessions` audit row.
//! The daily cap `maxPerDay` counts those audit rows for the current UTC day.

use crate::config::Config;
use crate::crypto::Crypto;
use crate::db::Store;
use crate::retention::table_has_column;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPruneReport {
    pub enabled: bool,
    pub cutoff_ms: Option<i64>,
    pub archived_days: u32,
    pub max_per_day: u32,
    pub eligible_trees: u64,
    pub eligible_sessions: u64,
    pub deleted_trees: u64,
    pub deleted_sessions: u64,
    pub deleted_today: u64,
    pub remaining_today: u64,
    pub blockers: BTreeMap<String, u64>,
    pub skipped_undecryptable_plugin_state: u64,
    pub applied: bool,
}

type TreeNodeRow = (String, String, i64, i64, i64, bool, i64, Option<i64>);

enum TreeVerdict {
    Eligible { sessions: u64, archived_at: i64 },
    Blocked(&'static str),
    Skipped(&'static str),
}

const TREE_CTE: &str = "WITH RECURSIVE tree(id) AS (
    SELECT id FROM sessions WHERE id = ?1 AND username = ?2
    UNION
    SELECT c.id FROM sessions c JOIN tree t ON c.parent_id = t.id WHERE c.username = ?2
  )";

fn scalar_exists(conn: &Connection, sql: &str, root: &str, owner: &str) -> Result<bool, String> {
    conn.query_row(sql, params![root, owner], |row| row.get(0))
        .map_err(|error| error.to_string())
}

fn pending_in_tree(
    conn: &Connection,
    table: &str,
    root: &str,
    owner: &str,
) -> Result<bool, String> {
    let sql = format!(
        "{TREE_CTE}
         SELECT EXISTS(
           SELECT 1 FROM {table} r
            WHERE r.session_id IN (SELECT id FROM tree) AND r.status = 'pending'
         )"
    );
    scalar_exists(conn, &sql, root, owner)
}

/// Read-only inputs shared by every tree evaluation in one retention run.
struct TreePolicy<'a> {
    config: &'a Config,
    plugins: Option<&'a crate::plugins::Plugins>,
    cutoff: i64,
    archived_expr: &'a str,
}

fn evaluate_tree(
    conn: &Connection,
    crypto: &Crypto,
    root: &str,
    owner: &str,
    policy: &TreePolicy<'_>,
) -> Result<TreeVerdict, String> {
    let (config, plugins, cutoff, archived_expr) = (
        policy.config,
        policy.plugins,
        policy.cutoff,
        policy.archived_expr,
    );
    if config.user(owner).is_none() {
        return Ok(TreeVerdict::Blocked("ownerRemoved"));
    }
    let sql = format!(
        "{TREE_CTE}
         SELECT id, username, archived, pinned, shared_public, paused_at IS NOT NULL,
                updated_at, {archived_expr}
           FROM sessions WHERE id IN (SELECT id FROM tree)"
    );
    let nodes: Vec<TreeNodeRow> = {
        let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![root, owner], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    if nodes.is_empty() {
        return Ok(TreeVerdict::Blocked("missing"));
    }
    let mut oldest_archive = i64::MAX;
    for (_, username, archived, pinned, shared_public, paused, _updated, archived_at) in &nodes {
        if username != owner {
            return Ok(TreeVerdict::Blocked("ownerMismatch"));
        }
        if *archived == 0 {
            return Ok(TreeVerdict::Blocked("notArchived"));
        }
        let Some(archived_at) = archived_at else {
            return Ok(TreeVerdict::Blocked("missingArchiveTime"));
        };
        if *archived_at >= cutoff {
            return Ok(TreeVerdict::Blocked("archivedTooRecently"));
        }
        oldest_archive = oldest_archive.max(*archived_at);
        if *pinned != 0 {
            return Ok(TreeVerdict::Blocked("pinned"));
        }
        if *shared_public != 0 {
            return Ok(TreeVerdict::Blocked("sharedPublic"));
        }
        if *paused {
            return Ok(TreeVerdict::Blocked("paused"));
        }
    }

    // Last activity is the newest message in the whole tree, not updated_at.
    let activity_sql = format!(
        "{TREE_CTE}
         SELECT MAX(created_at) FROM messages WHERE session_id IN (SELECT id FROM tree)"
    );
    let last_activity: Option<i64> = conn
        .query_row(&activity_sql, params![root, owner], |row| row.get(0))
        .map_err(|error| error.to_string())?;
    if last_activity.is_some_and(|at| at >= cutoff) {
        return Ok(TreeVerdict::Blocked("recentActivity"));
    }

    let share_sql = format!(
        "{TREE_CTE}
         SELECT EXISTS(
           SELECT 1 FROM session_shares sh WHERE sh.session_id IN (SELECT id FROM tree)
         )"
    );
    if scalar_exists(conn, &share_sql, root, owner)? {
        return Ok(TreeVerdict::Blocked("shared"));
    }

    // Plugin state: a plugin that declares a session as pinned (an active
    // mechanism, like an active goal) keeps the tree. Unknown plugin state
    // fails closed, so a removed plugin cannot silently release a session.
    let plugin_sql = format!(
        "{TREE_CTE}
         SELECT s.session_id, s.plugin, s.owner, s.state FROM session_plugin_state s
          WHERE s.session_id IN (SELECT id FROM tree)"
    );
    let plugin_rows: Vec<(String, String, String, String)> = {
        let mut statement = conn
            .prepare(&plugin_sql)
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![root, owner], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    // A pre-migration database still has the core goal table; the read-only
    // dry-run never migrates, so replay the old pin conservatively instead of
    // previewing an active goal as eligible (apply migrates first).
    if legacy_goal_in_tree(conn, root, owner)? {
        return Ok(TreeVerdict::Skipped("legacyGoalTable"));
    }
    if !plugin_rows.is_empty() {
        let Some(plugins) = plugins else {
            // Rows exist but no registry was built: fail closed.
            return Ok(TreeVerdict::Skipped("pluginRegistryUnavailable"));
        };
        for (session_id, plugin, row_owner, sealed) in plugin_rows {
            if row_owner != owner {
                return Ok(TreeVerdict::Skipped("pluginOwnerMismatch"));
            }
            let namespace = crate::plugin_state::namespace(&session_id, &plugin);
            let plain = match crate::plugin_state::decrypt_state_row(
                crypto, &row_owner, &namespace, &sealed,
            ) {
                Ok(plain) => plain,
                Err(_) => return Ok(TreeVerdict::Skipped("undecryptablePluginState")),
            };
            let state: Value = match serde_json::from_str(&plain) {
                Ok(state) => state,
                Err(_) => return Ok(TreeVerdict::Skipped("undecryptablePluginState")),
            };
            if plugins.pins_session(&plugin, &state) {
                return Ok(TreeVerdict::Blocked("activePlugin"));
            }
        }
    }

    for (table, reason) in [
        ("session_queue", "pendingQueue"),
        ("session_inbox", "pendingInbox"),
        ("permission_requests", "pendingPermissionRequest"),
        ("question_forms", "pendingQuestionForm"),
        ("handoff_items", "pendingHandoff"),
    ] {
        if pending_in_tree(conn, table, root, owner)? {
            return Ok(TreeVerdict::Blocked(reason));
        }
    }

    let automation_sql = format!(
        "{TREE_CTE}
         SELECT EXISTS(
           SELECT 1 FROM automations a
            WHERE a.session_id IN (SELECT id FROM tree)
              AND (a.status = 'active'
                   OR a.claim IS NOT NULL
                   OR a.lease_until IS NOT NULL
                   OR (a.status = 'paused' AND a.retry_at IS NOT NULL))
         )"
    );
    if scalar_exists(conn, &automation_sql, root, owner)? {
        return Ok(TreeVerdict::Blocked("activeAutomation"));
    }

    Ok(TreeVerdict::Eligible {
        sessions: nodes.len() as u64,
        archived_at: oldest_archive,
    })
}

/// Whether the tree still has a row in the pre-#144 core goal table. The
/// dry-run opens read-only and cannot migrate, so any legacy row skips the
/// tree; `--apply` migrates (or drops) the table before evaluating.
fn legacy_goal_in_tree(conn: &Connection, root: &str, owner: &str) -> Result<bool, String> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
                            WHERE type = 'table' AND name = 'session_goals')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    if !exists {
        return Ok(false);
    }
    let sql = format!(
        "{TREE_CTE}
         SELECT EXISTS(
           SELECT 1 FROM session_goals g WHERE g.session_id IN (SELECT id FROM tree)
         )"
    );
    scalar_exists(conn, &sql, root, owner)
}

fn tree_roots(conn: &Connection) -> Result<BTreeMap<String, (String, u64)>, String> {
    let rows: Vec<(String, String, Option<String>)> = {
        let mut statement = conn
            .prepare("SELECT id, username, parent_id FROM sessions")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    let mut nodes: HashMap<String, (String, Option<String>)> = HashMap::new();
    for (id, username, parent) in rows {
        nodes.insert(id, (username, parent));
    }
    let find_root = |start: &str| -> String {
        let mut current = start.to_string();
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            if !seen.insert(current.clone()) {
                return seen.into_iter().min().unwrap_or(current);
            }
            let Some((username, parent)) = nodes.get(&current) else {
                return current;
            };
            match parent {
                Some(parent_id)
                    if nodes
                        .get(parent_id)
                        .is_some_and(|(parent_user, _)| parent_user == username) =>
                {
                    current = parent_id.clone();
                }
                _ => return current,
            }
        }
    };
    let mut groups: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for id in nodes.keys() {
        let root = find_root(id);
        let owner = nodes
            .get(&root)
            .map(|(username, _)| username.clone())
            .unwrap_or_default();
        let entry = groups.entry(root).or_insert((owner, 0));
        entry.1 += 1;
    }
    Ok(groups)
}

fn count_deleted_today(conn: &Connection, now: i64) -> Result<u64, String> {
    let day_start = now - now.rem_euclid(DAY_MS);
    conn.query_row(
        "SELECT COUNT(*) FROM audit_log
          WHERE action = 'retention.sessions' AND created_at >= ?1",
        params![day_start],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count.max(0) as u64)
    .map_err(|error| error.to_string())
}

/// Run Ebene 2: dry-run (`apply=false`) only reports; apply deletes up to
/// `maxPerDay` eligible trees in one immediate transaction each.
pub fn prune_archived_sessions(
    store: &Store,
    config: &Config,
    now: i64,
    apply: bool,
) -> Result<SessionPruneReport, String> {
    let retention = &config.retention.sessions;
    let mut report = SessionPruneReport {
        enabled: retention.enabled,
        archived_days: retention.archived_days,
        max_per_day: retention.max_per_day,
        applied: apply && retention.enabled,
        ..Default::default()
    };
    if !retention.enabled {
        return Ok(report);
    }
    let cutoff = now - i64::from(retention.archived_days) * DAY_MS;
    report.cutoff_ms = Some(cutoff);
    let crypto = store.crypto().clone();
    // Build the plugin registry once for the whole run, outside the store
    // lock: a per-tree rebuild would run every plugin probe VM while holding
    // the connection. No plugin state rows means nothing to interpret.
    let has_plugin_state = {
        let conn = store.lock();
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_plugin_state)",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|error| error.to_string())?
    };
    let plugins = if has_plugin_state {
        Some(
            crate::plugins::Plugins::from_config(&config.plugins)
                .map_err(|error| format!("cannot load plugins for retention: {error}"))?,
        )
    } else {
        None
    };
    let mut candidates: Vec<(i64, String, String)> = Vec::new();
    {
        let conn = store.lock();
        let has_archived_at = table_has_column(&conn, "sessions", "archived_at")?;
        let archived_expr = if has_archived_at {
            "COALESCE(archived_at, updated_at)"
        } else {
            "updated_at"
        };
        report.deleted_today = count_deleted_today(&conn, now)?;
        let policy = TreePolicy {
            config,
            plugins: plugins.as_ref(),
            cutoff,
            archived_expr,
        };
        for (root, (owner, _)) in tree_roots(&conn)? {
            match evaluate_tree(&conn, &crypto, &root, &owner, &policy)? {
                TreeVerdict::Eligible {
                    sessions,
                    archived_at,
                } => {
                    report.eligible_trees += 1;
                    report.eligible_sessions += sessions;
                    candidates.push((archived_at, root, owner));
                }
                TreeVerdict::Blocked(reason) => {
                    *report.blockers.entry(reason.to_string()).or_default() += 1;
                }
                TreeVerdict::Skipped(reason) => {
                    *report.blockers.entry(reason.to_string()).or_default() += 1;
                    if reason == "undecryptablePluginState" {
                        report.skipped_undecryptable_plugin_state += 1;
                    }
                }
            }
        }
    }
    let remaining = u64::from(retention.max_per_day).saturating_sub(report.deleted_today);
    report.remaining_today = remaining;
    if !apply {
        return Ok(report);
    }
    candidates.sort();
    let archived_expr = "COALESCE(archived_at, updated_at)";
    let mut budget = remaining;
    for (_archived_at, root, owner) in candidates {
        if budget == 0 {
            break;
        }
        let mut conn = store.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let verdict = evaluate_tree(
            &tx,
            &crypto,
            &root,
            &owner,
            &TreePolicy {
                config,
                plugins: plugins.as_ref(),
                cutoff,
                archived_expr,
            },
        )?;
        let TreeVerdict::Eligible { sessions, .. } = verdict else {
            // Blocker appeared between the scan and the transaction: leave it.
            continue;
        };
        // #76 review: session_inbox has no FK cascade, and terminal
        // automations may still reference a session in the tree. Clean both
        // (including run history, event rows and automation KV namespaces)
        // inside the same immediate transaction so a whole-tree delete leaves
        // no sealed inbox/automation rows behind even when Ebene 1 is off.
        let automation_ids: Vec<(String, String)> = {
            let sql = format!(
                "{TREE_CTE}
                 SELECT a.id, a.username FROM automations a
                  WHERE a.session_id IN (SELECT id FROM tree)"
            );
            let mut statement = tx.prepare(&sql).map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![root, owner], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?
        };
        for (automation_id, automation_owner) in automation_ids {
            tx.execute(
                "DELETE FROM session_inbox WHERE automation_id = ?1 AND username = ?2",
                params![automation_id, automation_owner],
            )
            .map_err(|error| error.to_string())?;
            tx.execute(
                "DELETE FROM automation_runs WHERE automation_id = ?1 AND username = ?2",
                params![automation_id, automation_owner],
            )
            .map_err(|error| error.to_string())?;
            crate::mcp_event_store::delete_automation_event_rows_tx(&tx, &automation_id)?;
            crate::kv_store::delete_namespace_tx(&tx, &automation_owner, &automation_id)?;
            // #120 review: sealed observability rows and counter aggregates
            // belong to the automation too; pruning alone would keep them.
            crate::automation_observability_store::delete_automation_tx(
                &tx,
                &automation_owner,
                &automation_id,
            )?;
            tx.execute(
                "DELETE FROM automations WHERE id = ?1 AND username = ?2",
                params![automation_id, automation_owner],
            )
            .map_err(|error| error.to_string())?;
        }
        let inbox_sql = format!(
            "{TREE_CTE}
             DELETE FROM session_inbox
              WHERE session_id IN (SELECT id FROM tree) AND username = ?2"
        );
        tx.execute(&inbox_sql, params![root, owner])
            .map_err(|error| error.to_string())?;
        let delete_sql = format!(
            "{TREE_CTE}
             DELETE FROM sessions WHERE id IN (SELECT id FROM tree) AND username = ?2"
        );
        let deleted = tx
            .execute(&delete_sql, params![root, owner])
            .map_err(|error| error.to_string())?;
        let detail = format!("sessions={sessions}");
        tx.execute(
            "INSERT INTO audit_log (username, action, detail, ip, created_at)
             VALUES (?1, 'retention.sessions', ?2, NULL, ?3)",
            params![
                owner.chars().take(64).collect::<String>(),
                detail.chars().take(1000).collect::<String>(),
                now
            ],
        )
        .map_err(|error| error.to_string())?;
        // Browser profile data is per user and persistent (#105), so pruning
        // archived session trees deliberately leaves it untouched; only an
        // owner deletion or a user wipe removes it.
        tx.commit().map_err(|error| error.to_string())?;
        drop(conn);
        if deleted > 0 {
            report.deleted_trees += 1;
            report.deleted_sessions += sessions;
            report.deleted_today += 1;
            budget -= 1;
        }
    }
    report.remaining_today = u64::from(retention.max_per_day).saturating_sub(report.deleted_today);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_config;
    use crate::db::now_ms;
    use serde_json::json;

    fn fixture(name: &str, max_per_day: u32) -> (std::path::PathBuf, Config, Store) {
        let dir = std::env::temp_dir().join(format!(
            "hans-retention-sessions-{name}-{}-{}",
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
            "retention": {"sessions": {"enabled": true, "archivedDays": 30, "maxPerDay": max_per_day}},
        });
        let config = validate_config(&raw, "test").unwrap();
        let store = Store::open(&config.db).unwrap();
        (dir, config, store)
    }

    /// Create an archived session with an aged archive time and optional old
    /// message, leaving every other field in its eligible default state.
    fn archived_session(
        store: &Store,
        title: &str,
        parent: Option<&str>,
        archived_at: i64,
        old_message: bool,
    ) -> String {
        let id = match parent {
            Some(parent) => {
                store
                    .create_agent_session("alice", title, "general", Some(parent))
                    .unwrap()
                    .id
            }
            None => store.create_session("alice", title).unwrap().id,
        };
        store
            .set_session_flags(&id, "alice", None, Some(true))
            .unwrap();
        store
            .lock()
            .execute(
                "UPDATE sessions SET archived_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![archived_at, id],
            )
            .unwrap();
        if old_message {
            store
                .add_message(
                    &id,
                    "alice",
                    crate::db::NewMessage {
                        role: "user",
                        content: "old",
                        ..Default::default()
                    },
                )
                .unwrap();
            store
                .lock()
                .execute(
                    "UPDATE messages SET created_at = ?1 WHERE session_id = ?2",
                    params![archived_at, id],
                )
                .unwrap();
        }
        id
    }

    #[test]
    fn archived_only_blockers_and_tree_delete() {
        let (dir, config, store) = fixture("blockers", 10);
        let now = now_ms();
        let old = now - 100 * DAY_MS;
        let recent = now - DAY_MS;

        let root = archived_session(&store, "eligible-root", None, old, true);
        let child = archived_session(&store, "eligible-child", Some(&root), old, true);
        let root_profile = config.sandbox.data_dir.join("alice/browser").join(&root);
        let child_profile = config.sandbox.data_dir.join("alice/browser").join(&child);
        std::fs::create_dir_all(&root_profile).unwrap();
        std::fs::create_dir_all(&child_profile).unwrap();
        std::fs::write(root_profile.join("Cookies"), "secret").unwrap();
        // Delivered inbox (allowed by blocker scan) and a terminal automation
        // in the tree must be cleaned in the same E2 transaction.
        store
            .lock()
            .execute(
                "INSERT INTO session_inbox (id, username, session_id, automation_id, text, metadata, status, created_at)
                 VALUES ('i_delivered', 'alice', ?1, 'a_tree', ?2, NULL, 'delivered', ?3)",
                params![root, store.crypto().encrypt("alice", "sealed prompt").unwrap(), old],
            )
            .unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, last_outcome, created_at, updated_at)
                 VALUES ('a_tree', 'alice', ?1, '', '{}', '{}', 'UTC', 'paused', ?2, 'paused', ?2, ?2)",
                params![child, old],
            )
            .unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO automation_runs (username, automation_id, run_index, trigger_kind, action_type, started_at, finished_at, outcome, created_at)
                 VALUES ('alice', 'a_tree', 1, 'cron', 'prompt', ?1, ?1, 'done', ?1)",
                params![old],
            )
            .unwrap();
        // Observability rows of the same automation (#120 review): sealed free
        // text plus a counter aggregate must die with the tree.
        store
            .lock()
            .execute(
                "INSERT INTO automation_events (username, automation_id, run_index, kind, name, level, message, fields, created_at)
                 VALUES ('alice', 'a_tree', 1, 'log', 'info', 'info', ?1, NULL, ?2)",
                params![store.crypto().encrypt("alice", "sealed log").unwrap(), old],
            )
            .unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO automation_counters (username, automation_id, name, day_start, total, updated_at)
                 VALUES ('alice', 'a_tree', 'mail.decision', 0, 3, ?1)",
                params![old],
            )
            .unwrap();
        archived_session(&store, "not-archived", None, old, true);
        store
            .lock()
            .execute(
                "UPDATE sessions SET archived = 0, archived_at = NULL, updated_at = ?1 WHERE title = ?2",
                params![recent, store.crypto().encrypt("alice", "not-archived").unwrap()],
            )
            .unwrap();
        let recent_archived = archived_session(&store, "recent-archive", None, recent, true);
        let _ = recent_archived;
        let recent_activity = archived_session(&store, "recent-activity", None, old, false);
        store
            .add_message(
                &recent_activity,
                "alice",
                crate::db::NewMessage {
                    role: "user",
                    content: "new",
                    ..Default::default()
                },
            )
            .unwrap();
        let pinned = archived_session(&store, "pinned", None, old, true);
        store
            .set_session_flags(&pinned, "alice", Some(true), None)
            .unwrap();
        store
            .lock()
            .execute(
                "UPDATE sessions SET archived_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![old, pinned],
            )
            .unwrap();
        let public = archived_session(&store, "public", None, old, true);
        store
            .lock()
            .execute(
                "UPDATE sessions SET shared_public = 1 WHERE id = ?1",
                params![public],
            )
            .unwrap();
        let paused = archived_session(&store, "paused", None, old, true);
        store
            .lock()
            .execute(
                "UPDATE sessions SET paused_at = ?1 WHERE id = ?2",
                params![old, paused],
            )
            .unwrap();
        let shared = archived_session(&store, "shared", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_shares (session_id, username, created_at) VALUES (?1, 'bob', ?2)",
                params![shared, old],
            )
            .unwrap();
        // The goal is ordinary plugin state now: an active goal pins through
        // the goal plugin's `pinsSession`, a corrupt row fails closed.
        let active_goal = archived_session(&store, "active-goal", None, old, false);
        crate::plugin_state::save(
            &store,
            "goal",
            &active_goal,
            "alice",
            &json!({"text": "keep working", "status": "active", "verify": null, "lastCheck": null, "rounds": 0, "maxRounds": 50}),
        )
        .unwrap();
        let corrupt_goal = archived_session(&store, "corrupt-goal", None, old, false);
        store
            .lock()
            .execute(
                "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
                 VALUES (?1, 'goal', 'alice', 'not-a-sealed-goal', ?2)",
                params![corrupt_goal, old],
            )
            .unwrap();
        let pending_queue = archived_session(&store, "pending-queue", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_queue (id, username, session_id, text, model, status, created_at)
                 VALUES ('q1', 'alice', ?1, ?2, NULL, 'pending', ?3)",
                params![
                    pending_queue,
                    store.crypto().encrypt("alice", "queued").unwrap(),
                    old
                ],
            )
            .unwrap();
        let active_automation = archived_session(&store, "active-automation", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO automations (id, username, session_id, name, trigger, action, tz, status, next_due_at, created_at, updated_at)
                 VALUES ('a1', 'alice', ?1, '', '{}', '{}', 'UTC', 'active', ?2, ?2, ?2)",
                params![active_automation, old],
            )
            .unwrap();
        // Owner removed from config.
        store
            .lock()
            .execute(
                "INSERT INTO sessions (id, username, title, agent, shared_public, created_at, updated_at, pinned, archived, archived_at)
                 VALUES ('bob-session', 'bob', 'x', 'general', 0, ?1, ?1, 0, 1, ?1)",
                params![old],
            )
            .unwrap();

        let dry = prune_archived_sessions(&store, &config, now, false).unwrap();
        assert_eq!(dry.eligible_trees, 1, "blockers: {:?}", dry.blockers);
        assert_eq!(dry.eligible_sessions, 2);
        assert_eq!(dry.deleted_trees, 0);
        assert_eq!(dry.blockers.get("notArchived"), Some(&1));
        assert_eq!(dry.blockers.get("archivedTooRecently"), Some(&1));
        assert_eq!(dry.blockers.get("recentActivity"), Some(&1));
        assert_eq!(dry.blockers.get("pinned"), Some(&1));
        assert_eq!(dry.blockers.get("sharedPublic"), Some(&1));
        assert_eq!(dry.blockers.get("paused"), Some(&1));
        assert_eq!(dry.blockers.get("shared"), Some(&1));
        assert_eq!(dry.blockers.get("activePlugin"), Some(&1));
        assert_eq!(dry.blockers.get("undecryptablePluginState"), Some(&1));
        assert_eq!(dry.skipped_undecryptable_plugin_state, 1);
        assert_eq!(dry.blockers.get("pendingQueue"), Some(&1));
        assert_eq!(dry.blockers.get("activeAutomation"), Some(&1));
        assert_eq!(dry.blockers.get("ownerRemoved"), Some(&1));

        let applied = prune_archived_sessions(&store, &config, now, true).unwrap();
        assert_eq!(applied.deleted_trees, 1);
        assert_eq!(applied.deleted_sessions, 2);
        assert_eq!(applied.deleted_today, 1);
        let conn = store.lock();
        let exists = |id: &str| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(exists(&root), 0);
        assert_eq!(exists(&child), 0);
        assert!(
            root_profile.exists(),
            "pruning archived sessions keeps persistent browser data"
        );
        assert!(
            child_profile.exists(),
            "descendant browser data is untouched too"
        );
        assert_eq!(exists(&recent_activity), 1);
        assert_eq!(exists(&active_goal), 1);
        assert_eq!(exists("bob-session"), 1);
        let inbox_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM session_inbox WHERE session_id IN (?1, ?2)",
                params![root, child],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            inbox_left, 0,
            "whole-tree delete cleans delivered inbox rows"
        );
        let automation_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM automations WHERE id = 'a_tree'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(automation_left, 0);
        let runs_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM automation_runs WHERE automation_id = 'a_tree'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(runs_left, 0);
        let events_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM automation_events WHERE automation_id = 'a_tree'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            events_left, 0,
            "sealed observability events die with the tree"
        );
        let counters_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM automation_counters WHERE automation_id = 'a_tree'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(counters_left, 0, "counter aggregates die with the tree");
        let audit_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'retention.sessions'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1);
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pinned_plugin_state_keeps_the_session_and_bad_rows_fail_closed() {
        let (dir, config, store) = fixture("plugin-pin", 10);
        let now = now_ms();
        let old = now - 100 * DAY_MS;

        let pinned = archived_session(&store, "plugin-pinned", None, old, true);
        crate::plugin_state::save(&store, "example", &pinned, "alice", &json!({"pin": true}))
            .unwrap();
        let corrupt = archived_session(&store, "plugin-corrupt", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
                 VALUES (?1, 'example', 'alice', 'not-sealed', ?2)",
                params![corrupt, old],
            )
            .unwrap();
        let foreign = archived_session(&store, "plugin-foreign", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
                 VALUES (?1, 'example', 'bob', 'sealed-elsewhere', ?2)",
                params![foreign, old],
            )
            .unwrap();
        let free = archived_session(&store, "plugin-free", None, old, true);

        let dry = prune_archived_sessions(&store, &config, now, false).unwrap();
        assert_eq!(dry.blockers.get("activePlugin"), Some(&1));
        assert_eq!(dry.blockers.get("undecryptablePluginState"), Some(&1));
        assert_eq!(dry.blockers.get("pluginOwnerMismatch"), Some(&1));
        assert_eq!(dry.skipped_undecryptable_plugin_state, 1);
        assert_eq!(dry.eligible_trees, 1);

        let applied = prune_archived_sessions(&store, &config, now, true).unwrap();
        assert_eq!(applied.deleted_trees, 1);
        let conn = store.lock();
        for id in [&pinned, &corrupt, &foreign] {
            let left: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sessions WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 1, "{id} must survive");
        }
        let free_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE id = ?1",
                params![free],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(free_left, 0);
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plugin_state_pins_block_and_unreadable_rows_fail_closed() {
        use crate::config_plugins::PluginEntryConfig;
        let (dir, mut config, store) = fixture("plugins", 10);
        config.plugins.entries.insert(
            "example".to_string(),
            PluginEntryConfig {
                enabled: Some(true),
            },
        );
        let now = now_ms();
        let old = now - 100 * DAY_MS;

        let pinned = archived_session(&store, "pinned-plugin", None, old, true);
        crate::plugin_state::save(&store, "example", &pinned, "alice", &json!({"pin": true}))
            .unwrap();
        let unpinned = archived_session(&store, "unpinned-plugin", None, old, true);
        crate::plugin_state::save(
            &store,
            "example",
            &unpinned,
            "alice",
            &json!({"pin": false}),
        )
        .unwrap();
        // A row of another owner and a corrupt sealed row: both fail closed.
        let foreign = archived_session(&store, "foreign-plugin", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
                 VALUES (?1, 'example', 'bob', 'not-sealed', 1)",
                params![foreign],
            )
            .unwrap();
        let corrupt = archived_session(&store, "corrupt-plugin", None, old, true);
        store
            .lock()
            .execute(
                "INSERT INTO session_plugin_state (session_id, plugin, owner, state, updated_at)
                 VALUES (?1, 'example', 'alice', 'not-sealed', 1)",
                params![corrupt],
            )
            .unwrap();

        let dry = prune_archived_sessions(&store, &config, now, false).unwrap();
        assert_eq!(dry.blockers.get("activePlugin"), Some(&1), "{dry:?}");
        assert_eq!(dry.blockers.get("pluginOwnerMismatch"), Some(&1), "{dry:?}");
        assert_eq!(
            dry.blockers.get("undecryptablePluginState"),
            Some(&1),
            "{dry:?}"
        );
        assert_eq!(dry.skipped_undecryptable_plugin_state, 1);
        assert_eq!(
            dry.eligible_trees, 1,
            "only the unpinned plugin is eligible"
        );

        let applied = prune_archived_sessions(&store, &config, now, true).unwrap();
        assert_eq!(applied.deleted_trees, 1);
        let conn = store.lock();
        for (id, kept) in [
            (&pinned, true),
            (&foreign, true),
            (&corrupt, true),
            (&unpinned, false),
        ] {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sessions WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(exists, i64::from(kept), "session {id}");
        }
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_pre_migration_goal_table_is_never_previewed_as_eligible() {
        let (dir, config, store) = fixture("legacy-goal", 10);
        let now = now_ms();
        let old = now - 100 * DAY_MS;
        let id = archived_session(&store, "legacy-goal", None, old, true);
        store
            .lock()
            .execute_batch(
                "CREATE TABLE session_goals (
                   session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
                   owner TEXT NOT NULL,
                   goal TEXT NOT NULL,
                   updated_at INTEGER NOT NULL
                 );",
            )
            .unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO session_goals (session_id, owner, goal, updated_at)
                 VALUES (?1, 'alice', 'sealed', ?2)",
                params![id, old],
            )
            .unwrap();

        let dry = prune_archived_sessions(&store, &config, now, false).unwrap();
        assert_eq!(dry.eligible_trees, 0, "blockers: {:?}", dry.blockers);
        assert_eq!(dry.blockers.get("legacyGoalTable"), Some(&1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn daily_cap_limits_deleted_trees() {
        let (_dir, config, store) = fixture("cap", 1);
        let now = now_ms();
        let old = now - 100 * DAY_MS;
        let first = archived_session(&store, "first", None, old, true);
        let second = archived_session(&store, "second", None, old, true);
        let one = prune_archived_sessions(&store, &config, now, true).unwrap();
        assert_eq!(one.deleted_trees, 1);
        assert_eq!(one.remaining_today, 0);
        let same_day = prune_archived_sessions(&store, &config, now, true).unwrap();
        assert_eq!(same_day.deleted_trees, 0);
        let next_day = prune_archived_sessions(&store, &config, now + DAY_MS, true).unwrap();
        assert_eq!(next_day.deleted_trees, 1);
        let conn = store.lock();
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))
            .unwrap();
        assert_eq!(total, 0, "both eligible sessions eventually pruned");
        let _ = (first, second);
    }
}
