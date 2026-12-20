//! Read side of automation observability (#120): the query helpers behind
//! the public `Store` reads. Split from `automation_observability_store.rs`
//! to keep both files small; the write side (sealing, caps, retention) lives
//! there.

use super::*;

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

/// Result of one `GET .../stats` read: the owner check and every aggregate
/// come from the same locked connection, a *process-local* snapshot (the
/// store mutex), not a SQLite read transaction. A concurrent delete in this
/// process therefore answers `None` (404) instead of a 200 with empty data;
/// another process writing the same database file is not isolated.
pub struct AutomationStats {
    pub counters: Vec<CounterTotal>,
    pub summary: EventSummary,
    /// Only filled when `bucket_day` was requested.
    pub counter_days: Vec<CounterDay>,
}

impl Store {
    /// Cumulative counter totals for one owner automation, name-sorted.
    /// Day rows are summed with saturation: each row is capped at
    /// `MAX_COUNTER_TOTAL`, so a plain SQL `SUM` could overflow `i64`.
    pub fn automation_counter_totals(
        &self,
        username: &str,
        automation_id: &str,
    ) -> Result<Vec<CounterTotal>, String> {
        counter_totals(&self.lock(), username, automation_id)
    }

    /// Per-day counter aggregates (oldest day first, then name).
    pub fn automation_counter_days(
        &self,
        username: &str,
        automation_id: &str,
    ) -> Result<Vec<CounterDay>, String> {
        counter_days(&self.lock(), username, automation_id)
    }

    /// Event/log totals for one owner automation, with optional per-name and
    /// per-day breakdowns.
    pub fn automation_event_summary(
        &self,
        username: &str,
        automation_id: &str,
        bucket_day: bool,
    ) -> Result<EventSummary, String> {
        event_summary(&self.lock(), username, automation_id, bucket_day)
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
        let rows = event_rows(
            &self.lock(),
            username,
            automation_id,
            limit,
            kind,
            name,
            before,
        )?;
        self.open_events(username, rows)
    }

    /// One consistent page for `GET .../events`: the owner check and the read
    /// share one locked connection (a process-local snapshot via the store
    /// mutex, not a SQLite read transaction), so a concurrent delete in this
    /// process answers `None` (404) instead of a 200 with an empty page. One
    /// extra row is read to report whether an older page exists.
    pub fn automation_events_page(
        &self,
        username: &str,
        automation_id: &str,
        limit: i64,
        kind: Option<&str>,
        name: Option<&str>,
        before: Option<i64>,
    ) -> Result<Option<(Vec<AutomationEvent>, bool)>, String> {
        let limit = limit.max(0);
        let (rows, has_more) = {
            let conn = self.lock();
            if !automation_exists_conn(&conn, automation_id, username)? {
                return Ok(None);
            }
            let rows = event_rows(
                &conn,
                username,
                automation_id,
                limit.saturating_add(1),
                kind,
                name,
                before,
            )?;
            let has_more = rows.len() as i64 > limit;
            (
                rows.into_iter().take(limit as usize).collect::<Vec<_>>(),
                has_more,
            )
        };
        Ok(Some((self.open_events(username, rows)?, has_more)))
    }

    /// One process-local read snapshot for `GET .../stats` (the store mutex,
    /// not a SQLite read transaction): the owner check and every aggregate
    /// come from the same locked connection, so a concurrent delete in this
    /// process answers `None` (404) instead of a 200 with empty data.
    pub fn automation_stats(
        &self,
        username: &str,
        automation_id: &str,
        bucket_day: bool,
    ) -> Result<Option<AutomationStats>, String> {
        let conn = self.lock();
        if !automation_exists_conn(&conn, automation_id, username)? {
            return Ok(None);
        }
        Ok(Some(AutomationStats {
            counters: counter_totals(&conn, username, automation_id)?,
            summary: event_summary(&conn, username, automation_id, bucket_day)?,
            counter_days: if bucket_day {
                counter_days(&conn, username, automation_id)?
            } else {
                Vec::new()
            },
        }))
    }

    /// Decrypt sealed event text with the owner key.
    fn open_events(
        &self,
        username: &str,
        rows: Vec<EventRow>,
    ) -> Result<Vec<AutomationEvent>, String> {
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

/// Counter totals summed over day rows with saturation (each row is capped at
/// [`MAX_COUNTER_TOTAL`], so a plain SQL `SUM` could overflow `i64`).
fn counter_totals(
    conn: &Connection,
    username: &str,
    automation_id: &str,
) -> Result<Vec<CounterTotal>, String> {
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

fn counter_days(
    conn: &Connection,
    username: &str,
    automation_id: &str,
) -> Result<Vec<CounterDay>, String> {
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

fn event_summary(
    conn: &Connection,
    username: &str,
    automation_id: &str,
    bucket_day: bool,
) -> Result<EventSummary, String> {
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

fn event_rows(
    conn: &Connection,
    username: &str,
    automation_id: &str,
    limit: i64,
    kind: Option<&str>,
    name: Option<&str>,
    before: Option<i64>,
) -> Result<Vec<EventRow>, String> {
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
    Ok(rows)
}
