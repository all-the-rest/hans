//! Persistence for automation observability (#120): structured events/logs
//! and counter aggregates emitted from Code Mode automation runs.
//!
//! Free text (log messages and event-field JSON) is sealed with the owner key
//! and AEAD-bound to the username, exactly like every other automation text
//! field. Event/counter names, log levels and counter totals stay plaintext
//! metadata so owner-scoped aggregation runs in SQL; names are identifiers
//! (validated in `automation_observability`), never free text.
//!
//! Counters are stored as one aggregate row per (name, UTC day) - never one
//! row per increment. Totals are the SUM over the day rows, so a day bucket
//! and the cumulative total come from the same data and event pruning cannot
//! lose a counter.

use crate::automation_store::automation_exists_conn;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde_json::Value;

pub const DAY_MS: i64 = 86_400_000;
/// Aggregate ceiling: a counter saturates instead of overflowing SQLite's
/// signed 64-bit integer.
pub const MAX_COUNTER_TOTAL: i64 = 9_000_000_000_000_000_000;
pub const KIND_EVENT: &str = "event";
pub const KIND_LOG: &str = "log";

/// Schema creation is idempotent and runs on every `Store::open`.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS automation_events (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           username TEXT NOT NULL,
           automation_id TEXT NOT NULL,
           run_index INTEGER,
           kind TEXT NOT NULL,
           name TEXT NOT NULL,
           level TEXT,
           message TEXT,
           fields TEXT,
           created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS automation_events_owner_idx
           ON automation_events(username, automation_id, id DESC);
         CREATE TABLE IF NOT EXISTS automation_counters (
           username TEXT NOT NULL,
           automation_id TEXT NOT NULL,
           name TEXT NOT NULL,
           day_start INTEGER NOT NULL,
           total INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           PRIMARY KEY (username, automation_id, name, day_start)
         );",
    )
    .map_err(|error| format!("cannot initialise automation observability schema: {error}"))
}

/// Re-encrypt sealed event text with a new key, inside the caller's
/// transaction. Owner stays part of the AAD on both sides.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(i64, String, Option<String>, Option<String>)> = {
        let mut statement = conn
            .prepare(
                "SELECT id, username, message, fields FROM automation_events \
                  WHERE message IS NOT NULL OR fields IS NOT NULL",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, message, fields) in &rows {
        let message = match message {
            Some(text) => Some(new.encrypt(owner, &old.decrypt(owner, text)?)?),
            None => None,
        };
        let fields = match fields {
            Some(text) => Some(new.encrypt(owner, &old.decrypt(owner, text)?)?),
            None => None,
        };
        conn.execute(
            "UPDATE automation_events SET message=?1, fields=?2 WHERE id=?3",
            params![message, fields, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Delete every observability row of one owner automation inside the
/// caller's transaction (automation-delete cascade).
pub fn delete_automation_tx(
    conn: &Transaction<'_>,
    username: &str,
    automation_id: &str,
) -> Result<(), String> {
    for table in ["automation_events", "automation_counters"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE username=?1 AND automation_id=?2"),
            params![username, automation_id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// One structured emission; free text is sealed by the store.
pub struct NewAutomationEvent<'a> {
    pub username: &'a str,
    pub automation_id: &'a str,
    pub run_index: i64,
    /// [`KIND_EVENT`] or [`KIND_LOG`].
    pub kind: &'a str,
    pub name: &'a str,
    pub level: Option<&'a str>,
    pub message: Option<&'a str>,
    pub fields: &'a Value,
}

/// One decrypted event/log row, owner-scoped.
#[derive(Clone, Debug)]
pub struct AutomationEvent {
    pub id: i64,
    pub automation_id: String,
    pub run_index: Option<i64>,
    pub kind: String,
    pub name: String,
    pub level: Option<String>,
    pub message: Option<String>,
    pub fields: Value,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct CounterTotal {
    pub name: String,
    pub total: i64,
    pub updated_at: i64,
}

/// Raw event row: id, automation id, run, kind, name, level, message, fields,
/// created at.
type EventRow = (
    i64,
    String,
    Option<i64>,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
);

#[derive(Clone, Debug)]
pub struct CounterDay {
    pub name: String,
    pub day_start: i64,
    pub total: i64,
}

#[derive(Clone, Debug, Default)]
pub struct EventSummary {
    pub total: i64,
    /// `(kind, name, count)`, busiest first.
    pub by_name: Vec<(String, String, i64)>,
    /// `(day_start, count)`, oldest first; only when requested.
    pub by_day: Vec<(i64, i64)>,
}

impl Store {
    /// Persist one event/log row and prune the automation's events to the
    /// newest `keep` rows and, when `retention_days > 0`, to the retention
    /// window. Both bounds apply to events only; counters are a separate
    /// table and survive this pruning.
    pub fn record_automation_event(
        &self,
        event: &NewAutomationEvent<'_>,
        keep: i64,
        retention_days: u32,
    ) -> Result<(), String> {
        let crypto = self.crypto();
        let seal = |text: Option<&str>| -> Result<Option<String>, String> {
            match text {
                Some(text) => Ok(Some(crypto.encrypt(event.username, text)?)),
                None => Ok(None),
            }
        };
        let message = seal(event.message)?;
        let fields = crypto.encrypt(event.username, &event.fields.to_string())?;
        let created_at = now_ms();
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        // Emit-after-delete race: a run claimed before `delete_automation`
        // can still be executing. Re-check the owner row inside this write
        // transaction; a vanished automation drops the emission (the caller
        // answers `false`, never a bus event or an unreadable row).
        if !automation_exists_conn(&tx, event.automation_id, event.username)? {
            return Err("automation no longer exists".to_string());
        }
        tx.execute(
            "INSERT INTO automation_events
               (username, automation_id, run_index, kind, name, level, message, fields, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event.username,
                event.automation_id,
                event.run_index,
                event.kind,
                event.name,
                event.level,
                message,
                fields,
                created_at
            ],
        )
        .map_err(|error| error.to_string())?;
        // Hard per-automation cap: newest `keep` rows survive.
        tx.execute(
            "DELETE FROM automation_events
              WHERE username=?1 AND automation_id=?2 AND id IN (
                SELECT id FROM automation_events
                 WHERE username=?1 AND automation_id=?2
                 ORDER BY id DESC LIMIT -1 OFFSET ?3)",
            params![event.username, event.automation_id, keep.max(1)],
        )
        .map_err(|error| error.to_string())?;
        if retention_days > 0 {
            let cutoff = created_at - retention_days as i64 * DAY_MS;
            tx.execute(
                "DELETE FROM automation_events
                  WHERE username=?1 AND automation_id=?2 AND created_at < ?3",
                params![event.username, event.automation_id, cutoff],
            )
            .map_err(|error| error.to_string())?;
        }
        tx.commit().map_err(|error| error.to_string())
    }

    /// Add `delta` to the (name, UTC day) aggregate and return the name's new
    /// cumulative total. A brand-new name beyond `max_names` is an error
    /// (never silent truncation); old day rows are pruned when
    /// `retention_days > 0`.
    pub fn increment_automation_counter(
        &self,
        username: &str,
        automation_id: &str,
        name: &str,
        delta: i64,
        max_names: u32,
        retention_days: u32,
    ) -> Result<i64, String> {
        let now = now_ms();
        let day_start = now.div_euclid(DAY_MS) * DAY_MS;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        // Same emit-after-delete guard as `record_automation_event`: never
        // write counter rows for an automation whose owner row is gone.
        if !automation_exists_conn(&tx, automation_id, username)? {
            return Err("automation no longer exists".to_string());
        }
        let names: i64 = tx
            .query_row(
                "SELECT COUNT(DISTINCT name) FROM automation_counters \
                  WHERE username=?1 AND automation_id=?2",
                params![username, automation_id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM automation_counters \
                  WHERE username=?1 AND automation_id=?2 AND name=?3)",
                params![username, automation_id, name],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if !exists && names as u64 >= max_names as u64 {
            return Err(format!(
                "counter name limit reached for this automation (max {max_names} names)"
            ));
        }
        tx.execute(
            "INSERT INTO automation_counters
               (username, automation_id, name, day_start, total, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(username, automation_id, name, day_start) DO UPDATE SET
               total = MIN(total + excluded.total, ?7),
               updated_at = excluded.updated_at",
            params![
                username,
                automation_id,
                name,
                day_start,
                delta,
                now,
                MAX_COUNTER_TOTAL
            ],
        )
        .map_err(|error| error.to_string())?;
        // The published total is read after the prune so it can never exceed
        // what `/stats` reports, and summed with saturation: day rows are each
        // capped at MAX_COUNTER_TOTAL, their plain SQL SUM could overflow i64.
        if retention_days > 0 {
            let cutoff = day_start - retention_days as i64 * DAY_MS;
            tx.execute(
                "DELETE FROM automation_counters
                  WHERE username=?1 AND automation_id=?2 AND day_start < ?3",
                params![username, automation_id, cutoff],
            )
            .map_err(|error| error.to_string())?;
        }
        let total: i64 = {
            let mut statement = tx
                .prepare(
                    "SELECT total FROM automation_counters \
                      WHERE username=?1 AND automation_id=?2 AND name=?3",
                )
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![username, automation_id, name], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            let mut total = 0i64;
            for row in rows {
                total = total.saturating_add(row.map_err(|error| error.to_string())?);
            }
            total
        };
        tx.commit().map_err(|error| error.to_string())?;
        Ok(total)
    }

    /// Cumulative counter totals for one owner automation, name-sorted.
    /// Day rows are summed with saturation: each row is capped at
    /// `MAX_COUNTER_TOTAL`, so a plain SQL `SUM` could overflow `i64`.
    pub fn automation_counter_totals(
        &self,
        username: &str,
        automation_id: &str,
    ) -> Result<Vec<CounterTotal>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT name, total, updated_at FROM automation_counters \
                  WHERE username=?1 AND automation_id=?2 ORDER BY name",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, automation_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        let mut totals: Vec<CounterTotal> = Vec::new();
        for row in rows {
            let (name, total, updated_at) = row.map_err(|error| error.to_string())?;
            match totals.last_mut() {
                Some(last) if last.name == name => {
                    last.total = last.total.saturating_add(total);
                    last.updated_at = last.updated_at.max(updated_at);
                }
                _ => totals.push(CounterTotal {
                    name,
                    total,
                    updated_at,
                }),
            }
        }
        Ok(totals)
    }

    /// Per-day counter aggregates (oldest day first, then name).
    pub fn automation_counter_days(
        &self,
        username: &str,
        automation_id: &str,
    ) -> Result<Vec<CounterDay>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT name, day_start, SUM(total) FROM automation_counters \
                  WHERE username=?1 AND automation_id=?2 \
                  GROUP BY name, day_start ORDER BY day_start, name",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, automation_id], |row| {
                Ok(CounterDay {
                    name: row.get(0)?,
                    day_start: row.get(1)?,
                    total: row.get(2)?,
                })
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(rows)
    }

    /// Event/log totals for one owner automation, with optional per-name and
    /// per-day breakdowns.
    pub fn automation_event_summary(
        &self,
        username: &str,
        automation_id: &str,
        bucket_day: bool,
    ) -> Result<EventSummary, String> {
        let conn = self.lock();
        let mut summary = EventSummary {
            total: conn
                .query_row(
                    "SELECT COUNT(*) FROM automation_events WHERE username=?1 AND automation_id=?2",
                    params![username, automation_id],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?,
            ..EventSummary::default()
        };
        {
            let mut statement = conn
                .prepare(
                    "SELECT kind, name, COUNT(*) FROM automation_events \
                      WHERE username=?1 AND automation_id=?2 \
                      GROUP BY kind, name ORDER BY COUNT(*) DESC, name",
                )
                .map_err(|error| error.to_string())?;
            summary.by_name = statement
                .query_map(params![username, automation_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
        }
        if bucket_day {
            let mut statement = conn
                .prepare(
                    "SELECT (created_at / ?3) * ?3, COUNT(*) FROM automation_events \
                      WHERE username=?1 AND automation_id=?2 \
                      GROUP BY 1 ORDER BY 1",
                )
                .map_err(|error| error.to_string())?;
            summary.by_day = statement
                .query_map(params![username, automation_id, DAY_MS], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
        }
        Ok(summary)
    }

    /// Newest-first events/logs for one owner automation, optionally
    /// filtered by kind, name and an id cursor (`before`). Sealed text is
    /// opened with the owner key.
    pub fn list_automation_events(
        &self,
        username: &str,
        automation_id: &str,
        limit: i64,
        kind: Option<&str>,
        name: Option<&str>,
        before: Option<i64>,
    ) -> Result<Vec<AutomationEvent>, String> {
        let rows: Vec<EventRow> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare(
                    "SELECT id, automation_id, run_index, kind, name, level, message, fields, created_at
                       FROM automation_events
                      WHERE username=?1 AND automation_id=?2
                        AND (?3 IS NULL OR kind=?3)
                        AND (?4 IS NULL OR name=?4)
                        AND (?5 IS NULL OR id < ?5)
                      ORDER BY id DESC LIMIT ?6",
                )
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(
                    params![username, automation_id, kind, name, before, limit.max(0)],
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
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            rows
        };
        let crypto = self.crypto();
        let open = |text: Option<String>| -> Result<Option<String>, String> {
            match text {
                Some(text) if text.starts_with(crate::crypto::PREFIX) => {
                    Ok(Some(crypto.decrypt(username, &text)?))
                }
                other => Ok(other),
            }
        };
        rows.into_iter()
            .map(
                |(id, automation_id, run_index, kind, name, level, message, fields, created_at)| {
                    let fields = match open(fields)? {
                        Some(text) if !text.is_empty() => serde_json::from_str(&text)
                            .map_err(|_| "stored event fields are not valid JSON".to_string())?,
                        _ => Value::Object(serde_json::Map::new()),
                    };
                    Ok(AutomationEvent {
                        id,
                        automation_id,
                        run_index,
                        kind,
                        name,
                        level,
                        message: open(message)?,
                        fields,
                        created_at,
                    })
                },
            )
            .collect()
    }
}
