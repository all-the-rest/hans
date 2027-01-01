//! Persistence and polling for permission requests and question forms.
//! `detail`, `fields` and `answers` are sealed with the owner's key
//! (AEAD associated data = username, as in `db.rs`/`automation_store.rs`).
//! Poll loops never hold the store lock while sleeping: each iteration
//! is one short scoped query.

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::gates::GateContext;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};
use std::time::Duration;

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS permission_requests (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           tool TEXT NOT NULL,
           detail TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           expires_at INTEGER,
           created_at INTEGER NOT NULL,
           answered_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS permission_requests_idx
           ON permission_requests(username, session_id, status, created_at);
         CREATE TABLE IF NOT EXISTS question_forms (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           tool_call_id TEXT,
           fields TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'pending',
           answers TEXT,
           expires_at INTEGER,
           created_at INTEGER NOT NULL,
           answered_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS question_forms_idx
           ON question_forms(username, session_id, status, created_at);",
    )
    .map_err(|error| format!("cannot initialise gate schema: {error}"))
}

fn seal(store: &Store, username: &str, value: &Value) -> Result<String, String> {
    store.crypto().encrypt(username, &value.to_string())
}

fn open(store: &Store, username: &str, stored: &str) -> Result<Value, String> {
    let text = store.crypto().decrypt(username, stored)?;
    serde_json::from_str(&text).map_err(|error| format!("invalid stored gate JSON: {error}"))
}

#[derive(Debug, Clone)]
pub struct PendingPermission {
    pub id: String,
    pub tool: String,
    pub detail: Value,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct FormRow {
    pub id: String,
    pub status: String,
    pub payload: Value,
    pub answers: Option<Value>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplyOutcome {
    Applied,
    NotFound,
    Conflict,
}

pub fn create_permission(
    store: &Store,
    username: &str,
    session_id: &str,
    tool: &str,
    detail: &Value,
    expires_at: i64,
) -> Result<String, String> {
    let id = crate::db::random_id("pmr_");
    let sealed = seal(store, username, detail)?;
    store.lock().execute(
        "INSERT INTO permission_requests (id, username, session_id, tool, detail, status, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        params![id, username, session_id, tool, sealed, expires_at, now_ms()],
    ).map_err(|error| error.to_string())?;
    Ok(id)
}

/// Pending, unexpired requests for one owner session, oldest first.
pub fn list_pending_permissions(
    store: &Store,
    username: &str,
    session_id: &str,
    now: i64,
) -> Result<Vec<PendingPermission>, String> {
    let rows: Vec<(String, String, String, i64, Option<i64>)> = {
        let conn = store.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, tool, detail, created_at, expires_at FROM permission_requests
             WHERE username = ?1 AND session_id = ?2 AND status = 'pending'
               AND (expires_at IS NULL OR expires_at > ?3) ORDER BY created_at, id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, session_id, now], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    rows.into_iter()
        .map(|(id, tool, sealed, created_at, expires_at)| {
            Ok(PendingPermission {
                id,
                tool,
                detail: open(store, username, &sealed)?,
                created_at,
                expires_at,
            })
        })
        .collect()
}

/// Owner/session-scoped `(tool, detail)` for one request (#64 standing
/// rules derive their action pattern from the stored detail).
pub fn get_permission_detail(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<Option<(String, Value)>, String> {
    let row: Option<(String, String)> = store.lock().query_row(
        "SELECT tool, detail FROM permission_requests WHERE id = ?1 AND username = ?2 AND session_id = ?3",
        params![id, username, session_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(|error| error.to_string())?;
    match row {
        Some((tool, sealed)) => Ok(Some((tool, open(store, username, &sealed)?))),
        None => Ok(None),
    }
}

pub fn get_permission_status(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<Option<String>, String> {
    store.lock().query_row(
        "SELECT status FROM permission_requests WHERE id = ?1 AND username = ?2 AND session_id = ?3",
        params![id, username, session_id],
        |row| row.get::<_, String>(0),
    ).optional().map_err(|error| error.to_string())
}

pub fn list_all_permission_ids(
    store: &Store,
    username: &str,
    session_id: &str,
) -> Result<Vec<String>, String> {
    let conn = store.lock();
    let mut statement = conn.prepare(
        "SELECT id FROM permission_requests WHERE username = ?1 AND session_id = ?2 ORDER BY created_at, id",
    ).map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(params![username, session_id], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

fn permission_tool(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<Option<String>, String> {
    store.lock().query_row(
        "SELECT tool FROM permission_requests WHERE id = ?1 AND username = ?2 AND session_id = ?3",
        params![id, username, session_id],
        |row| row.get::<_, String>(0),
    ).optional().map_err(|error| error.to_string())
}

/// Atomic pending -> allowed/denied. An elapsed deadline cannot be
/// answered (the poller will expire it); anything non-pending conflicts.
pub fn reply_permission(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
    decision: &str,
) -> Result<(ReplyOutcome, Option<String>), String> {
    let now = now_ms();
    let status = if decision == "allow" {
        "allowed"
    } else {
        "denied"
    };
    let tool = permission_tool(store, username, session_id, id)?;
    let changes = store
        .lock()
        .execute(
            "UPDATE permission_requests SET status = ?1, answered_at = ?2
         WHERE id = ?3 AND username = ?4 AND session_id = ?5 AND status = 'pending'
           AND (expires_at IS NULL OR expires_at > ?2)",
            params![status, now, id, username, session_id],
        )
        .map_err(|error| error.to_string())?;
    let outcome = if changes > 0 {
        ReplyOutcome::Applied
    } else if tool.is_none() {
        ReplyOutcome::NotFound
    } else {
        ReplyOutcome::Conflict
    };
    Ok((outcome, tool))
}

/// Test/maintenance helper: move a pending deadline into the past so the
/// poll loop expires the row on its next iteration.
pub fn expire_permission_now(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<bool, String> {
    let changes = store.lock().execute(
        "UPDATE permission_requests SET expires_at = 1 WHERE id = ?1 AND username = ?2 AND session_id = ?3 AND status = 'pending'",
        params![id, username, session_id],
    ).map_err(|error| error.to_string())?;
    Ok(changes > 0)
}

fn expire_permission_row(store: &Store, username: &str, session_id: &str, id: &str) {
    let _ = store.lock().execute(
        "UPDATE permission_requests SET status = 'expired', answered_at = ?1
         WHERE id = ?2 AND username = ?3 AND session_id = ?4 AND status = 'pending'",
        params![now_ms(), id, username, session_id],
    );
}

#[derive(Debug, PartialEq, Eq)]
pub enum PermissionOutcome {
    Allowed,
    Denied,
    TimedOut,
    Cancelled,
}

fn permission_row(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<Option<(String, Option<i64>)>, String> {
    store.lock().query_row(
        "SELECT status, expires_at FROM permission_requests WHERE id = ?1 AND username = ?2 AND session_id = ?3",
        params![id, username, session_id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
    ).optional().map_err(|error| error.to_string())
}

/// Block the turn until the owner replies, the deadline passes, or the
/// turn is interrupted. Emits `permission_replied` on the turn stream.
pub fn wait_permission(
    store: &Store,
    ctx: &GateContext<'_>,
    request_id: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> PermissionOutcome {
    loop {
        if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            expire_permission_row(store, ctx.username, ctx.session_id, request_id);
            emit(
                &json!({"type": "permission_replied", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool, "decision": "cancelled"}),
            );
            ctx.events.publish(
                ctx.username,
                "permission.replied",
                json!({
                    "sessionId": ctx.session_id, "requestId": request_id, "decision": "cancelled",
                }),
            );
            return PermissionOutcome::Cancelled;
        }
        match permission_row(store, ctx.username, ctx.session_id, request_id) {
            Ok(Some((status, _))) if status == "allowed" => {
                emit(
                    &json!({"type": "permission_replied", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool, "decision": "allow"}),
                );
                return PermissionOutcome::Allowed;
            }
            Ok(Some((status, _))) if status == "denied" => {
                emit(
                    &json!({"type": "permission_replied", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool, "decision": "deny"}),
                );
                return PermissionOutcome::Denied;
            }
            Ok(Some((status, _))) if status == "expired" => {
                emit(
                    &json!({"type": "permission_replied", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool, "decision": "expired"}),
                );
                return PermissionOutcome::TimedOut;
            }
            Ok(Some((_, Some(expires_at)))) if expires_at <= now_ms() => {
                expire_permission_row(store, ctx.username, ctx.session_id, request_id);
                emit(
                    &json!({"type": "permission_replied", "sessionId": ctx.session_id, "requestId": request_id, "tool": ctx.tool, "decision": "expired"}),
                );
                ctx.events.publish(
                    ctx.username,
                    "permission.replied",
                    json!({
                        "sessionId": ctx.session_id, "requestId": request_id, "decision": "expired",
                    }),
                );
                return PermissionOutcome::TimedOut;
            }
            Ok(Some(_)) => {}
            Ok(None) => return PermissionOutcome::Denied,
            Err(_) => return PermissionOutcome::Denied,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn create_form(
    store: &Store,
    username: &str,
    session_id: &str,
    tool_call_id: Option<&str>,
    payload: &Value,
    expires_at: i64,
) -> Result<String, String> {
    let id = crate::db::random_id("qfm_");
    let sealed = seal(store, username, payload)?;
    store.lock().execute(
        "INSERT INTO question_forms (id, username, session_id, tool_call_id, fields, status, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        params![id, username, session_id, tool_call_id, sealed, expires_at, now_ms()],
    ).map_err(|error| error.to_string())?;
    Ok(id)
}

/// Pending unexpired question definitions for one owner session; never reads answers.
pub struct PendingForm {
    pub id: String,
    pub question: String,
    pub fields: Vec<Value>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

pub fn list_pending_forms(
    store: &Store,
    username: &str,
    session_id: &str,
    now: i64,
) -> Result<Vec<PendingForm>, String> {
    let rows: Vec<(String, String, i64, Option<i64>)> = {
        let conn = store.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, fields, created_at, expires_at FROM question_forms
                 WHERE username = ?1 AND session_id = ?2 AND status = 'pending'
                   AND (expires_at IS NULL OR expires_at > ?3)
                 ORDER BY created_at, id LIMIT 101",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, session_id, now], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    if rows.len() > 100 {
        return Err("too many pending forms".to_string());
    }
    rows.into_iter()
        .map(|(id, sealed, created_at, expires_at)| {
            let payload = open(store, username, &sealed)?;
            let (question, fields) = crate::gates::parse_question_args(&payload)
                .map_err(|_| "stored form schema is invalid".to_string())?;
            Ok(PendingForm {
                id,
                question,
                fields,
                created_at,
                expires_at,
            })
        })
        .collect()
}

pub fn get_form(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
) -> Result<Option<FormRow>, String> {
    let row: Option<(String, String, Option<String>, Option<i64>)> = store.lock().query_row(
        "SELECT status, fields, answers, expires_at FROM question_forms WHERE id = ?1 AND username = ?2 AND session_id = ?3",
        params![id, username, session_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(|error| error.to_string())?;
    match row {
        Some((status, fields, answers, expires_at)) => Ok(Some(FormRow {
            id: id.to_string(),
            status,
            payload: open(store, username, &fields)?,
            answers: match answers {
                Some(text) if !text.is_empty() => Some(open(store, username, &text)?),
                _ => None,
            },
            expires_at,
        })),
        None => Ok(None),
    }
}

pub fn list_all_form_ids(
    store: &Store,
    username: &str,
    session_id: &str,
) -> Result<Vec<String>, String> {
    let conn = store.lock();
    let mut statement = conn.prepare(
        "SELECT id FROM question_forms WHERE username = ?1 AND session_id = ?2 ORDER BY created_at, id",
    ).map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(params![username, session_id], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

/// Atomic pending -> answered with the sealed answers.
pub fn reply_form(
    store: &Store,
    username: &str,
    session_id: &str,
    id: &str,
    answers: &Value,
) -> Result<ReplyOutcome, String> {
    let sealed = seal(store, username, answers)?;
    let now = now_ms();
    let changes = store
        .lock()
        .execute(
            "UPDATE question_forms SET status = 'answered', answers = ?1, answered_at = ?2
         WHERE id = ?3 AND username = ?4 AND session_id = ?5 AND status = 'pending'
           AND (expires_at IS NULL OR expires_at > ?2)",
            params![sealed, now, id, username, session_id],
        )
        .map_err(|error| error.to_string())?;
    if changes > 0 {
        return Ok(ReplyOutcome::Applied);
    }
    match get_form(store, username, session_id, id)? {
        None => Ok(ReplyOutcome::NotFound),
        Some(_) => Ok(ReplyOutcome::Conflict),
    }
}

fn expire_form_row(store: &Store, username: &str, session_id: &str, id: &str) {
    let _ = store.lock().execute(
        "UPDATE question_forms SET status = 'expired', answered_at = ?1
         WHERE id = ?2 AND username = ?3 AND session_id = ?4 AND status = 'pending'",
        params![now_ms(), id, username, session_id],
    );
}

/// Block the turn until the owner answers, the deadline passes, or the
/// turn is interrupted. Returns `{"answers": {...}}` for the agent.
pub fn wait_form(
    store: &Store,
    ctx: &GateContext<'_>,
    form_id: &str,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<Value, String> {
    loop {
        if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            expire_form_row(store, ctx.username, ctx.session_id, form_id);
            emit(
                &json!({"type": "form_replied", "sessionId": ctx.session_id, "formId": form_id, "decision": "cancelled"}),
            );
            ctx.events.publish(
                ctx.username,
                "form.replied",
                json!({
                    "sessionId": ctx.session_id, "formId": form_id, "decision": "cancelled",
                }),
            );
            return Err("question cancelled".to_string());
        }
        match get_form(store, ctx.username, ctx.session_id, form_id) {
            Ok(Some(row)) if row.status == "answered" => {
                emit(
                    &json!({"type": "form_replied", "sessionId": ctx.session_id, "formId": form_id, "decision": "answered"}),
                );
                return Ok(json!({"answers": row.answers.unwrap_or(Value::Null)}));
            }
            Ok(Some(row)) if row.status == "expired" => {
                emit(
                    &json!({"type": "form_replied", "sessionId": ctx.session_id, "formId": form_id, "decision": "expired"}),
                );
                return Err("question timed out".to_string());
            }
            Ok(Some(row)) if row.expires_at.is_some_and(|expires| expires <= now_ms()) => {
                expire_form_row(store, ctx.username, ctx.session_id, form_id);
                emit(
                    &json!({"type": "form_replied", "sessionId": ctx.session_id, "formId": form_id, "decision": "expired"}),
                );
                ctx.events.publish(
                    ctx.username,
                    "form.replied",
                    json!({
                        "sessionId": ctx.session_id, "formId": form_id, "decision": "expired",
                    }),
                );
                return Err("question timed out".to_string());
            }
            Ok(Some(_)) => {}
            Ok(None) => return Err("question timed out".to_string()),
            Err(error) => return Err(error),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    fn move_rows(
        conn: &Transaction<'_>,
        old: &Crypto,
        new: &Crypto,
        table: &str,
        columns: &[&str],
    ) -> Result<(), String> {
        let cols: Vec<String> = columns.iter().map(|c| format!("{c} AS {c}")).collect();
        let sql = format!("SELECT id, username, {} FROM {table}", cols.join(", "));
        let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                let mut values = vec![row.get::<_, String>(1)?];
                for index in 2..2 + columns.len() {
                    let value: Option<String> = row.get(index)?;
                    values.push(value.unwrap_or_default());
                }
                Ok((row.get::<_, String>(0)?, values))
            })
            .map_err(|error| error.to_string())?;
        let rows: Vec<(String, Vec<String>)> = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        for (id, values) in rows {
            let owner = &values[0];
            for (column, sealed) in columns.iter().zip(&values[1..]) {
                if sealed.is_empty() {
                    continue;
                }
                let plain = old.decrypt(owner, sealed)?;
                let resealed = new.encrypt(owner, &plain)?;
                conn.execute(
                    &format!("UPDATE {table} SET {column} = ?1 WHERE id = ?2"),
                    params![resealed, id],
                )
                .map_err(|error| error.to_string())?;
            }
        }
        Ok(())
    }
    move_rows(conn, old, new, "permission_requests", &["detail"])?;
    move_rows(conn, old, new, "question_forms", &["fields", "answers"])
}
