//! Persistence for MCP push-event subscriptions and their encrypted inbox.
//!
//! Recording an event is one transaction: the inbox row (deduplicated by a
//! deterministic id over `(server, automation_id, event_id)`) and the
//! subscription cursor update commit together, and the cursor is persisted
//! at receipt — before any dispatch. Delivery to automations is therefore
//! at-least-once. Payloads are sealed with the automation owner's key like
//! `session_inbox` rows; cursors are opaque server resume tokens, not user
//! data, and stay plaintext.

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};

pub const MAX_EVENT_BYTES: usize = 16 * 1024;
pub const MAX_CURSOR_BYTES: usize = 4096;
pub const MAX_INBOX_ATTEMPTS: i64 = 3;
pub const MAX_EVENT_LISTENERS: usize = 64;
pub const MAX_PENDING_EVENTS_PER_AUTOMATION: i64 = 256;
/// Terminal (`done`/`failed`) inbox rows older than this are pruned in tick.
pub const TERMINAL_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const PRUNE_BATCH: u32 = 1000;

pub fn cursor_ok(cursor: &str) -> bool {
    cursor.len() <= MAX_CURSOR_BYTES
}

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
           automation_id TEXT PRIMARY KEY,
           server TEXT NOT NULL,
           event_name TEXT NOT NULL,
           cursor TEXT,
           status TEXT NOT NULL DEFAULT 'connecting',
           error TEXT,
           updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS mcp_event_inbox (
           id TEXT PRIMARY KEY,
           automation_id TEXT NOT NULL,
           username TEXT NOT NULL,
           server TEXT NOT NULL,
           event_name TEXT NOT NULL,
           event_id TEXT NOT NULL,
           payload_sealed TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           claim_token TEXT,
           lease_until INTEGER,
           attempts INTEGER NOT NULL DEFAULT 0,
           last_error TEXT,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           UNIQUE(server, automation_id, event_id)
         );
         CREATE INDEX IF NOT EXISTS mcp_event_inbox_pending_idx
           ON mcp_event_inbox(status, lease_until, created_at);",
    )
    .map_err(|error| format!("cannot initialise MCP event schema: {error}"))?;
    sweep_orphans(conn)
}

/// Delete subscription/inbox rows whose automation no longer exists
/// (downgrade/rollback or a crashed delete). No-op before `automations`
/// exists. The subscription cursor is the only cursor store; an older
/// database may still carry a dead inbox `cursor` column, ignored here.
pub fn sweep_orphans(conn: &Connection) -> Result<(), String> {
    let has_automations: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='automations')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    if !has_automations {
        return Ok(());
    }
    conn.execute_batch(
        "DELETE FROM mcp_event_subscriptions
           WHERE automation_id NOT IN (SELECT id FROM automations);
         DELETE FROM mcp_event_inbox
           WHERE automation_id NOT IN (SELECT id FROM automations);",
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Delete both event rows for one automation, inside the caller's
/// transaction. Callers must only invoke this after the owner-scoped
/// automation delete matched (A2/H1 ownership boundary).
pub fn delete_automation_event_rows_tx(
    tx: &Transaction<'_>,
    automation_id: &str,
) -> Result<(), String> {
    tx.execute(
        "DELETE FROM mcp_event_inbox WHERE automation_id=?1",
        params![automation_id],
    )
    .map_err(|error| error.to_string())?;
    tx.execute(
        "DELETE FROM mcp_event_subscriptions WHERE automation_id=?1",
        params![automation_id],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Clear a subscription only for manual recovery from `gap`/`error`, owner
/// scoped, inside the caller's transaction. Healthy pause->resume keeps
/// the persisted cursor.
pub fn clear_terminal_subscription_tx(
    tx: &Transaction<'_>,
    automation_id: &str,
    username: &str,
) -> Result<(), String> {
    tx.execute(
        "DELETE FROM mcp_event_subscriptions
          WHERE automation_id=?1 AND status IN ('gap','error')
            AND automation_id IN (SELECT id FROM automations WHERE username=?2)",
        params![automation_id, username],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Re-encrypt event inbox payloads inside the caller's transaction.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, payload_sealed FROM mcp_event_inbox")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, sealed) in &rows {
        let value = new.encrypt(owner, &old.decrypt(owner, sealed)?)?;
        conn.execute(
            "UPDATE mcp_event_inbox SET payload_sealed=?1 WHERE id=?2",
            params![value, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Deterministic inbox id: SHA-256 over the dedup triple (stable across
/// processes, unlike `DefaultHasher`).
fn event_inbox_id(server: &str, automation_id: &str, event_id: &str) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for part in [server, automation_id, event_id] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(4 + digest.len() * 2);
    out.push_str("mev_");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[derive(Clone, Debug)]
pub struct EventSubscription {
    pub automation_id: String,
    pub server: String,
    pub event_name: String,
    pub cursor: Option<String>,
    pub status: String,
    pub error: Option<String>,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct PendingEvent {
    pub id: String,
    pub automation_id: String,
    pub username: String,
    pub server: String,
    pub event_name: String,
    pub event_id: String,
    /// Decrypted `{server, event, eventId, timestamp, data}` payload.
    pub payload: Value,
    pub attempts: i64,
}

/// One active event automation, as the listener supervisor consumes it.
#[derive(Clone, Debug)]
pub struct DesiredEvent {
    pub automation_id: String,
    pub username: String,
    pub session_id: String,
    pub agent: String,
    pub server: String,
    pub event: String,
    pub args: Value,
    /// Existing subscription status from the same JOIN query, if any.
    pub subscription_status: Option<String>,
}

impl DesiredEvent {
    pub fn signature(&self) -> String {
        format!(
            "{}\0{}\0{}",
            self.server,
            self.event,
            serde_json::to_string(&self.args).unwrap_or_default()
        )
    }
}

/// Parse an `event` trigger JSON into (server, event, args), if it is one.
pub fn event_trigger_parts(trigger: &Value) -> Option<(String, String, Value)> {
    let parsed = crate::cron::parse_trigger(trigger).ok()?;
    match parsed {
        crate::cron::Trigger::Event {
            server,
            event,
            args,
        } => Some((server, event, args)),
        _ => None,
    }
}

type SubscriptionRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    i64,
);

fn subscription_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubscriptionRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

const SUBSCRIPTION_COLUMNS: &str =
    "automation_id, server, event_name, cursor, status, error, updated_at";

impl Store {
    /// Create the subscription row for a fresh event automation, if absent.
    /// A resumed automation has its row deleted (see
    /// `automation_store::set_automation_status`), so this also restarts
    /// tracking after a gap/error.
    pub fn ensure_event_subscription(
        &self,
        automation_id: &str,
        server: &str,
        event_name: &str,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT OR IGNORE INTO mcp_event_subscriptions
                 (automation_id, server, event_name, cursor, status, error, updated_at)
                 VALUES (?1, ?2, ?3, NULL, 'connecting', NULL, ?4)",
                params![automation_id, server, event_name, now_ms()],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn delete_event_subscription(&self, automation_id: &str) -> Result<(), String> {
        self.lock()
            .execute(
                "DELETE FROM mcp_event_subscriptions WHERE automation_id=?1",
                params![automation_id],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Trigger changed (#98): drop the old subscription and every pending
    /// inbox event from it, then install the new subscription when the
    /// automation still listens to an event. Runs inside the caller's
    /// Immediate transaction (`automation_store::update_automation`), so the
    /// automation row, subscription and inbox commit or roll back together.
    /// Owner-scoped; terminal inbox rows stay for the documented retention
    /// and `(server, automation_id, event_id)` dedup invariant.
    pub fn reset_event_subscription_tx(
        tx: &Transaction<'_>,
        automation_id: &str,
        username: &str,
        next: Option<(&str, &str)>,
    ) -> Result<(), String> {
        tx.execute(
            "DELETE FROM mcp_event_inbox
              WHERE automation_id=?1 AND username=?2 AND status IN ('pending','claimed')",
            params![automation_id, username],
        )
        .map_err(|error| error.to_string())?;
        tx.execute(
            "DELETE FROM mcp_event_subscriptions
              WHERE automation_id=?1
                AND automation_id IN (SELECT id FROM automations WHERE username=?2)",
            params![automation_id, username],
        )
        .map_err(|error| error.to_string())?;
        if let Some((server, event_name)) = next {
            tx.execute(
                "INSERT INTO mcp_event_subscriptions
                 (automation_id, server, event_name, cursor, status, error, updated_at)
                 VALUES (?1, ?2, ?3, NULL, 'connecting', NULL, ?4)",
                params![automation_id, server, event_name, now_ms()],
            )
            .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    pub fn event_subscription(
        &self,
        automation_id: &str,
    ) -> Result<Option<EventSubscription>, String> {
        let conn = self.lock();
        let row = conn
            .query_row(
                &format!("SELECT {SUBSCRIPTION_COLUMNS} FROM mcp_event_subscriptions WHERE automation_id=?1"),
                params![automation_id],
                subscription_from,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        Ok(row.map(
            |(automation_id, server, event_name, cursor, status, error, updated_at)| {
                EventSubscription {
                    automation_id,
                    server,
                    event_name,
                    cursor,
                    status,
                    error,
                    updated_at,
                }
            },
        ))
    }

    /// All subscriptions owned (via their automation) by one user, for the
    /// slash command and API visibility.
    pub fn event_subscriptions_for_user(
        &self,
        username: &str,
    ) -> Result<Vec<EventSubscription>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT s.automation_id, s.server, s.event_name, s.cursor, s.status, s.error, s.updated_at
                   FROM mcp_event_subscriptions s
                   JOIN automations a ON a.id = s.automation_id
                  WHERE a.username=?1 ORDER BY s.updated_at DESC",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username], subscription_from)
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(rows
            .into_iter()
            .map(
                |(automation_id, server, event_name, cursor, status, error, updated_at)| {
                    EventSubscription {
                        automation_id,
                        server,
                        event_name,
                        cursor,
                        status,
                        error,
                        updated_at,
                    }
                },
            )
            .collect())
    }

    /// Batch-create missing subscription rows in one transaction (caller
    /// passes only rows the JOIN reported missing).
    pub fn ensure_event_subscriptions_batch(
        &self,
        rows: &[(String, String, String)],
    ) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let now = now_ms();
        for (automation_id, server, event_name) in rows {
            tx.execute(
                "INSERT OR IGNORE INTO mcp_event_subscriptions
                 (automation_id, server, event_name, cursor, status, error, updated_at)
                 VALUES (?1, ?2, ?3, NULL, 'connecting', NULL, ?4)",
                params![automation_id, server, event_name, now],
            )
            .map_err(|error| error.to_string())?;
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Delete terminal inbox rows older than `cutoff_ms`, bounded per call.
    pub fn prune_terminal_event_rows(&self, cutoff_ms: i64, limit: u32) -> Result<usize, String> {
        self.lock()
            .execute(
                "DELETE FROM mcp_event_inbox WHERE id IN (
                   SELECT id FROM mcp_event_inbox
                    WHERE status IN ('done','failed') AND updated_at <= ?1
                    ORDER BY updated_at LIMIT ?2)",
                params![cutoff_ms, limit],
            )
            .map_err(|error| error.to_string())
    }

    pub fn set_event_subscription_status(
        &self,
        automation_id: &str,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "UPDATE mcp_event_subscriptions
                    SET status=?1, error=?2, updated_at=?3 WHERE automation_id=?4
                      AND (status IS NOT ?1 OR error IS NOT ?2)",
                params![status, error, now_ms(), automation_id],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// The single capped cursor writer. Oversized cursors are rejected,
    /// never stored or truncated. Only non-terminal subscriptions advance:
    /// a late Active/Heartbeat racing a dispatch-set `error`/`gap` must not
    /// resurrect the subscription status.
    pub fn set_event_subscription_cursor(
        &self,
        automation_id: &str,
        cursor: &str,
        status: &str,
    ) -> Result<(), String> {
        if !cursor_ok(cursor) {
            return Err("event cursor exceeds the maximum length".to_string());
        }
        self.lock()
            .execute(
                "UPDATE mcp_event_subscriptions
                    SET cursor=?1, status=?2, error=NULL, updated_at=?3
                  WHERE automation_id=?4
                    AND status IN ('connecting','active','reconnecting')",
                params![cursor, status, now_ms(), automation_id],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Active, unexpired event automations in ONE JOIN (automation +
    /// session agent + existing subscription status). Expired and
    /// session-less rows are excluded, so reconcile needs no per-row
    /// session/subscription queries. The supervisor reconciles listener
    /// threads against this set each tick.
    pub fn desired_event_automations(&self, now: i64) -> Result<Vec<DesiredEvent>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT a.id, a.username, a.session_id, s.agent, a.trigger, sub.status
                   FROM automations a
                   JOIN sessions s ON s.id = a.session_id AND s.username = a.username
                   LEFT JOIN mcp_event_subscriptions sub ON sub.automation_id = a.id
                  WHERE a.status='active' AND (a.expires_at IS NULL OR a.expires_at > ?1)
                  ORDER BY a.id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![now], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        drop(conn);
        let mut out = Vec::new();
        for (automation_id, username, session_id, agent, trigger_text, subscription_status) in rows
        {
            let Ok(trigger) = serde_json::from_str::<Value>(&trigger_text) else {
                continue;
            };
            if let Some((server, event, args)) = event_trigger_parts(&trigger) {
                out.push(DesiredEvent {
                    automation_id,
                    username,
                    session_id,
                    agent,
                    server,
                    event,
                    args,
                    subscription_status,
                });
            }
        }
        Ok(out)
    }

    pub fn active_event_automations(&self) -> Result<Vec<DesiredEvent>, String> {
        self.desired_event_automations(now_ms())
    }

    /// Record one received event in a single transaction: re-verify the
    /// automation is still active with this exact trigger (generation
    /// guard), insert the deduplicated inbox row, and advance the persisted
    /// cursor — all before dispatch. Returns false when the guard rejected
    /// the write or the event was a duplicate.
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        automation_id: &str,
        username: &str,
        server: &str,
        event_name: &str,
        event_id: &str,
        timestamp: &str,
        data: &Value,
        cursor: Option<&str>,
        expected_args: &Value,
    ) -> Result<bool, String> {
        let sized = json!({"eventId": event_id, "timestamp": timestamp, "data": data});
        if sized.to_string().len() > MAX_EVENT_BYTES {
            return Err("event exceeds the 16 KiB bound".to_string());
        }
        if let Some(cursor) = cursor {
            if !cursor_ok(cursor) {
                return Err("event cursor exceeds the maximum length".to_string());
            }
        }
        let payload = json!({
            "server": server,
            "event": event_name,
            "eventId": event_id,
            "timestamp": timestamp,
            "data": data,
        });
        let sealed = self
            .crypto()
            .encrypt(username, &payload.to_string())
            .map_err(|error| error.to_string())?;
        let id = event_inbox_id(server, automation_id, event_id);
        let now = now_ms();
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let guard: Option<(String, String)> = transaction
            .query_row(
                "SELECT username, trigger FROM automations WHERE id=?1 AND status='active'",
                params![automation_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((owner, trigger_text)) = guard else {
            return Ok(false);
        };
        if owner != username {
            return Ok(false);
        }
        let Ok(trigger) = serde_json::from_str::<Value>(&trigger_text) else {
            return Ok(false);
        };
        match event_trigger_parts(&trigger) {
            Some((want_server, want_event, want_args))
                if want_server == server
                    && want_event == event_name
                    && want_args == *expected_args => {}
            _ => return Ok(false),
        }
        let pending: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM mcp_event_inbox
                  WHERE automation_id=?1 AND status IN ('pending','claimed')",
                params![automation_id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if pending >= MAX_PENDING_EVENTS_PER_AUTOMATION {
            return Err(
                "pending event limit reached; resume the automation to resubscribe".to_string(),
            );
        }
        let inserted = transaction
            .execute(
                "INSERT OR IGNORE INTO mcp_event_inbox
                 (id, automation_id, username, server, event_name, event_id,
                  payload_sealed, status, attempts, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', 0, ?8, ?8)",
                params![
                    id,
                    automation_id,
                    username,
                    server,
                    event_name,
                    event_id,
                    sealed,
                    now
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction
            .execute(
                "INSERT INTO mcp_event_subscriptions
                 (automation_id, server, event_name, cursor, status, error, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', NULL, ?5)
                 ON CONFLICT(automation_id) DO UPDATE SET
                   cursor = COALESCE(?4, mcp_event_subscriptions.cursor),
                   status='active', error=NULL, updated_at=?5",
                params![automation_id, server, event_name, cursor, now],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(inserted == 1)
    }

    /// Ids of pending inbox rows whose automation is active. Expired claims
    /// are claimable again (a crashed dispatcher must not strand events).
    pub fn claimable_event_ids(&self, now: i64, limit: u32) -> Result<Vec<String>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT i.id FROM mcp_event_inbox i
                   JOIN automations a ON a.id = i.automation_id AND a.status='active'
                  WHERE (a.expires_at IS NULL OR a.expires_at > ?1)
                    AND (i.status='pending' OR (i.status='claimed' AND (i.lease_until IS NULL OR i.lease_until <= ?1)))
                    AND i.attempts < ?2
                  ORDER BY i.created_at, i.id LIMIT ?3",
            )
            .map_err(|error| error.to_string())?;
        let ids = statement
            .query_map(params![now, MAX_INBOX_ATTEMPTS, limit], |row| row.get(0))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(ids)
    }

    /// CAS-claim one inbox row for dispatch; returns the claim token.
    pub fn claim_event_inbox(
        &self,
        id: &str,
        now: i64,
        lease_ms: i64,
    ) -> Result<Option<String>, String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("operating system random source");
        let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let changes = self
            .lock()
            .execute(
                "UPDATE mcp_event_inbox
                    SET status='claimed', claim_token=?1, lease_until=?2 + ?3, updated_at=?2
                  WHERE id=?4 AND attempts < ?5
                    AND (status='pending' OR (status='claimed' AND (lease_until IS NULL OR lease_until <= ?2)))",
                params![token, now, lease_ms, id, MAX_INBOX_ATTEMPTS],
            )
            .map_err(|error| error.to_string())?;
        Ok((changes == 1).then_some(token))
    }

    pub fn pending_event(&self, id: &str) -> Result<Option<PendingEvent>, String> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT id, automation_id, username, server, event_name, event_id, payload_sealed, attempts
                   FROM mcp_event_inbox WHERE id=?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((id, automation_id, username, server, event_name, event_id, sealed, attempts)) =
            row
        else {
            return Ok(None);
        };
        let opened = self.crypto().decrypt(&username, &sealed)?;
        let payload: Value = serde_json::from_str(&opened)
            .map_err(|error| format!("invalid stored event payload: {error}"))?;
        Ok(Some(PendingEvent {
            id,
            automation_id,
            username,
            server,
            event_name,
            event_id,
            payload,
            attempts,
        }))
    }

    /// Release a claim without counting an attempt (automation busy, paused
    /// mid-dispatch, or claim lost before execution).
    pub fn release_event_claim(&self, id: &str, token: &str) -> Result<(), String> {
        self.lock()
            .execute(
                "UPDATE mcp_event_inbox
                    SET status='pending', claim_token=NULL, lease_until=NULL, updated_at=?1
                  WHERE id=?2 AND claim_token=?3 AND status='claimed'",
                params![now_ms(), id, token],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Settle a claimed row: done on success; on failure count the attempt
    /// and either requeue (`pending`, next tick) or terminate (`failed`).
    /// Returns the new status, or `None` when the claim was not held.
    pub fn settle_event_inbox(
        &self,
        id: &str,
        token: &str,
        success: bool,
        error: Option<&str>,
    ) -> Result<Option<String>, String> {
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let attempts: Option<i64> = transaction
            .query_row(
                "SELECT attempts FROM mcp_event_inbox WHERE id=?1 AND claim_token=?2 AND status='claimed'",
                params![id, token],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(attempts) = attempts else {
            return Ok(None);
        };
        let now = now_ms();
        let (status, next_attempts) = if success {
            ("done", attempts)
        } else if attempts + 1 >= MAX_INBOX_ATTEMPTS {
            ("failed", attempts + 1)
        } else {
            ("pending", attempts + 1)
        };
        transaction
            .execute(
                "UPDATE mcp_event_inbox
                    SET status=?1, attempts=?2, claim_token=NULL, lease_until=NULL,
                        last_error=?3, updated_at=?4
                  WHERE id=?5 AND claim_token=?6",
                params![status, next_attempts, error, now, id, token],
            )
            .map_err(|e| e.to_string())?;
        transaction.commit().map_err(|e| e.to_string())?;
        Ok(Some(status.to_string()))
    }
}
