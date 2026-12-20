//! Per-tool MCP policy state (#63): the operator-approved tool snapshot and
//! per-tool enabled/mode state for every MCP server.
//!
//! Owner model: MCP servers are operator/global configuration (#62), so
//! tool state is server-global, not per-user. Descriptions and input
//! schemas (live and approved copies) are sealed at rest with the operator
//! owner's key (AEAD AAD = the operator username stored on the server row);
//! tool names, enabled/mode/pending flags and classifications are plain
//! columns, like other stores. The operator owner is the first enabled
//! `admin` in the operator config (see [`operator_owner`]); with several
//! admins the state is shared operator state sealed to that first admin, and
//! every admin may mutate it (mutations decrypt with the row's owner, never
//! the caller's). All mutation routes are admin-only, so a non-admin can
//! never approve, enable or run a tool. Deleting an account that owns rows
//! hands them to the successor (`mcp_operator_handover`), even when it was
//! disabled or demoted first and is no longer the current owner: global policy
//! is re-sealed, never wiped or stranded.
//!
//! Snapshot lifecycle: the first successful `tools/list` for a server with
//! no recorded server row bootstraps the approved snapshot (operator
//! configured the server, so its initial tool set is the approved set,
//! enabled with mode `allow` — this preserves pre-#63 behaviour). Every
//! later sync diffs live tools against the approved snapshot: brand-new
//! and changed tools land `disabled + pending-review` (the approved copy
//! is kept until approval), unchanged tools keep their state, and removed
//! tools drop their rows. Approving a pending tool copies the live payload
//! into the approved snapshot and enables it with its stored mode (the
//! classification default unless the owner set a mode explicitly).
//! [`reset_tools`] forgets the snapshot (keeping the server row, so the
//! next sync does not bootstrap) and makes every tool pending again.

use crate::config::Config;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Bounds for server-declared tool metadata kept in the snapshot (#63).
pub const MAX_DESCRIPTION_CHARS: usize = 2048;
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024;
pub const MAX_TOOLS_PER_SERVER: usize = 256;

/// The operator owner every server-global row is sealed to: the first
/// enabled `admin`, else the first configured admin, else the first user,
/// else a fixed pseudo-owner (sealing still works; admin routes stay
/// fail-closed). Disabled admins are skipped because their credentials are
/// revoked and the operator state must stay reachable.
pub fn operator_owner(config: &Config) -> String {
    operator_owner_from(&config.user_list())
}

/// Same selection rule over an explicit list: used by delete, which must
/// compute the successor owner from the post-delete user set before wiping.
pub fn operator_owner_from(users: &[crate::config::User]) -> String {
    users
        .iter()
        .find(|user| user.role == "admin" && !user.disabled)
        .or_else(|| users.iter().find(|user| user.role == "admin"))
        .or_else(|| users.first())
        .map(|user| user.username.clone())
        .unwrap_or_else(|| "__operator__".to_string())
}

/// Classification honesty rule: derived ONLY from explicit `annotations`
/// the server supplied. `readOnlyHint: true` -> `read`; `readOnlyHint:
/// false` or `destructiveHint: true` -> `write`; conflicting or absent
/// hints -> `unknown`. Hans never guesses from names or descriptions.
pub fn classify(annotations: &Value) -> &'static str {
    let read_only = annotations.get("readOnlyHint").and_then(Value::as_bool);
    let destructive = annotations.get("destructiveHint").and_then(Value::as_bool);
    match (read_only, destructive) {
        (Some(true), Some(true)) => "unknown",
        (Some(true), _) => "read",
        (Some(false), _) | (_, Some(true)) => "write",
        _ => "unknown",
    }
}

/// Default permission mode when a tool is first enabled/approved without
/// an explicit owner choice: `read` -> `allow`, everything else -> `ask`.
pub fn default_mode(classification: &str) -> &'static str {
    if classification == "read" {
        "allow"
    } else {
        "ask"
    }
}

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS mcp_tool_servers (
           server TEXT PRIMARY KEY,
           owner TEXT NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS mcp_tools (
           server TEXT NOT NULL,
           tool TEXT NOT NULL,
           owner TEXT NOT NULL,
           enabled INTEGER NOT NULL DEFAULT 0,
           mode TEXT NOT NULL DEFAULT 'ask',
           mode_explicit INTEGER NOT NULL DEFAULT 0,
           pending INTEGER NOT NULL DEFAULT 1,
           classification TEXT NOT NULL DEFAULT 'unknown',
           sealed_live TEXT NOT NULL DEFAULT '',
           sealed_approved TEXT NOT NULL DEFAULT '',
           updated_at INTEGER NOT NULL,
           PRIMARY KEY (server, tool)
         );
         CREATE INDEX IF NOT EXISTS mcp_tools_server_idx ON mcp_tools(server);",
    )
    .map_err(|error| format!("cannot initialise MCP tool policy schema: {error}"))
}

/// One live tool as declared by the server, before scrubbing/bounding.
#[derive(Clone, Debug)]
pub struct LiveTool {
    pub name: String,
    pub description: String,
    pub schema: Value,
    pub classification: String,
}

/// Effective per-tool state with the live payload opened.
#[derive(Clone, Debug)]
pub struct ToolPolicy {
    pub server: String,
    pub tool: String,
    pub description: String,
    pub input_schema: Value,
    pub classification: String,
    pub enabled: bool,
    pub mode: String,
    pub mode_explicit: bool,
    pub pending: bool,
    /// True when the live payload equals the approved snapshot payload.
    pub approved: bool,
    pub approved_description: Option<String>,
    pub approved_classification: Option<String>,
    /// SHA-256 hex of the approved payload, when a snapshot entry exists.
    pub fingerprint: Option<String>,
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

/// Replace every configured secret (url/command/args/env/auth values)
/// in arbitrary text so a server echoing them can never leak them back.
pub fn scrub_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret.as_str(), "[redacted]");
        }
    }
    out
}

/// Scrub a JSON value by replacing secret occurrences in every string
/// and object key (recursive walk — serialized-form replacement would
/// miss secrets whose JSON-escaped form differs from the raw secret).
pub fn scrub_value(value: &Value, secrets: &[String]) -> Value {
    match value {
        Value::String(text) => Value::String(scrub_text(text, secrets)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| scrub_value(v, secrets)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (scrub_text(k, secrets), scrub_value(v, secrets)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn bounded_description(text: &str, secrets: &[String]) -> String {
    scrub_text(text, secrets)
        .chars()
        .take(MAX_DESCRIPTION_CHARS)
        .collect()
}

fn bounded_schema(value: &Value, secrets: &[String]) -> Value {
    let scrubbed = scrub_value(value, secrets);
    if scrubbed.to_string().len() > MAX_SCHEMA_BYTES {
        json!({"type": "object", "properties": {}, "_truncated": true})
    } else {
        scrubbed
    }
}

fn payload_text(description: &str, schema: &Value, classification: &str) -> String {
    json!({"description": description, "inputSchema": schema, "classification": classification})
        .to_string()
}

fn fingerprint(payload: &str) -> String {
    let digest = Sha256::digest(payload.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn server_owner(conn: &Connection, server: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT owner FROM mcp_tool_servers WHERE server = ?1",
        params![server],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| error.to_string())
}

/// Whether a server row exists (snapshot bootstrapped or reset at least
/// once). Gate/manager checks use this to fail closed for unknown tools
/// of a policy-managed server while staying legacy for unmanaged ones.
/// Errors propagate so gate callers can deny instead of treating a
/// broken store as "unmanaged" (fail-open).
pub fn server_initialized(store: &Store, server: &str) -> Result<bool, String> {
    Ok(server_owner(&store.lock(), server)?.is_some())
}

type ToolRow = (String, i64, String, i64, i64, String, String, String);

/// Whether a policy server row exists for `server` (owner-scoped read).
pub fn server_row_exists(store: &Store, server: &str) -> bool {
    let conn = store.lock();
    server_owner(&conn, server).ok().flatten().is_some()
}

/// Create the server row if absent (operator owner), so the next sync is
/// non-bootstrap (pending-review). INSERT OR IGNORE keeps an existing owner.
/// Returns whether this call actually inserted the row, so a caller can undo
/// only its own seed.
pub fn ensure_server_row(store: &Store, server: &str, owner: &str) -> Result<bool, String> {
    let inserted = store
        .lock()
        .execute(
            "INSERT OR IGNORE INTO mcp_tool_servers (server, owner, updated_at) VALUES (?1, ?2, ?3)",
            params![server, owner, now_ms()],
        )
        .map_err(|error| error.to_string())?;
    Ok(inserted > 0)
}

/// Plaintext classification column for one tool, or None for unknown.
pub fn tool_classification(store: &Store, server: &str, tool: &str) -> Option<String> {
    let conn = store.lock();
    conn.query_row(
        "SELECT classification FROM mcp_tools WHERE server = ?1 AND tool = ?2",
        params![server, tool],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn load_rows_conn(conn: &Connection, server: &str) -> Result<Vec<ToolRow>, String> {
    let mut statement = conn
        .prepare(
            "SELECT tool, enabled, mode, mode_explicit, pending, classification, sealed_live, sealed_approved
             FROM mcp_tools WHERE server = ?1 ORDER BY tool",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(params![server], |row| {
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
        .map_err(|error| error.to_string())
}

fn load_rows(store: &Store, server: &str) -> Result<Vec<ToolRow>, String> {
    load_rows_conn(&store.lock(), server)
}

fn open_payload(store: &Store, owner: &str, sealed: &str) -> Result<Option<Value>, String> {
    if sealed.is_empty() {
        return Ok(None);
    }
    let text = store.crypto().decrypt(owner, sealed)?;
    Ok(Some(
        serde_json::from_str(&text).map_err(|error| error.to_string())?,
    ))
}

fn row_to_policy(
    store: &Store,
    server: &str,
    owner: &str,
    row: &ToolRow,
) -> Result<ToolPolicy, String> {
    let (tool, enabled, mode, explicit, pending, classification, sealed_live, sealed_approved) =
        row;
    let live = open_payload(store, owner, sealed_live)?;
    let approved = open_payload(store, owner, sealed_approved)?;
    let description = live
        .as_ref()
        .and_then(|v| v.get("description"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let input_schema = live
        .as_ref()
        .and_then(|v| v.get("inputSchema"))
        .cloned()
        .unwrap_or(Value::Null);
    let is_approved = *pending != 1 && approved.is_some() && live.is_some() && approved == live;
    Ok(ToolPolicy {
        server: server.to_string(),
        tool: tool.clone(),
        description,
        input_schema,
        classification: classification.clone(),
        enabled: *enabled != 0,
        mode: mode.clone(),
        mode_explicit: *explicit != 0,
        pending: *pending != 0,
        approved: is_approved,
        approved_description: approved
            .as_ref()
            .and_then(|v| v.get("description"))
            .and_then(Value::as_str)
            .map(str::to_string),
        approved_classification: approved
            .as_ref()
            .and_then(|v| v.get("classification"))
            .and_then(Value::as_str)
            .map(str::to_string),
        fingerprint: approved.as_ref().map(|v| fingerprint(&v.to_string())),
    })
}

/// All stored tools for one server, oldest-declared order by name.
pub fn list_tools(store: &Store, server: &str) -> Result<Vec<ToolPolicy>, String> {
    let Some(owner) = server_owner(&store.lock(), server)? else {
        return Ok(Vec::new());
    };
    let rows = load_rows(store, server)?;
    rows.iter()
        .map(|row| row_to_policy(store, server, &owner, row))
        .collect()
}

/// One tool's effective state, or `None` when no row exists.
pub fn get_tool(store: &Store, server: &str, tool: &str) -> Result<Option<ToolPolicy>, String> {
    let Some(owner) = server_owner(&store.lock(), server)? else {
        return Ok(None);
    };
    let conn = store.lock();
    let row: Option<ToolRow> = conn
        .query_row(
            "SELECT tool, enabled, mode, mode_explicit, pending, classification, sealed_live, sealed_approved
             FROM mcp_tools WHERE server = ?1 AND tool = ?2",
            params![server, tool],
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
                ))
            },
        )
        .optional()
        .map_err(|error| error.to_string())?;
    match row {
        Some(row) => Ok(Some(row_to_policy(store, server, &owner, &row)?)),
        None => Ok(None),
    }
}

/// Diff a fresh live `tools/list` against the approved snapshot and
/// persist the resulting state. `owner_hint` (the operator owner) is
/// used only when this server has never been seen (bootstrap). Secrets
/// are scrubbed from descriptions/schemas before sealing, so a server
/// echoing a configured credential cannot store it (marker discipline).
pub fn sync_tools(
    store: &Store,
    server: &str,
    owner_hint: &str,
    secrets: &[String],
    live_tools: &[LiveTool],
) -> Result<(), String> {
    let crypto = store.crypto().clone();
    let conn = store.lock();
    let existing_owner = server_owner(&conn, server)?;
    let bootstrap = existing_owner.is_none();
    let existing: Vec<ToolRow> = load_rows_conn(&conn, server)?;
    let now = now_ms();
    // Prepare scrubbed/bounded live payloads (dedupe by name, bounded).
    let mut live: Vec<(String, String, String)> = Vec::new(); // name, payload, classification
    for tool in live_tools.iter().take(MAX_TOOLS_PER_SERVER) {
        if live.iter().any(|(name, _, _)| name == &tool.name) {
            continue;
        }
        let description = bounded_description(&tool.description, secrets);
        let schema = bounded_schema(&tool.schema, secrets);
        let payload = payload_text(&description, &schema, &tool.classification);
        live.push((tool.name.clone(), payload, tool.classification.clone()));
    }
    if bootstrap {
        conn.execute(
            "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(server) DO NOTHING",
            params![server, owner_hint, now],
        )
        .map_err(|error| error.to_string())?;
    }
    let owner = server_owner(&conn, server)?.unwrap_or_else(|| owner_hint.to_string());
    let sealed_live: Vec<String> = live
        .iter()
        .map(|(_, payload, _)| crypto.encrypt(&owner, payload))
        .collect::<Result<Vec<_>, _>>()?;
    // Removed live tools drop their rows and permission state.
    for row in &existing {
        if !live.iter().any(|(name, _, _)| name == &row.0) {
            conn.execute(
                "DELETE FROM mcp_tools WHERE server = ?1 AND tool = ?2",
                params![server, row.0],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    for ((name, payload, classification), sealed) in live.iter().zip(sealed_live.iter()) {
        let row = existing.iter().find(|candidate| &candidate.0 == name);
        match row {
            None if bootstrap => {
                conn.execute(
                    "INSERT INTO mcp_tools (server, tool, owner, enabled, mode, mode_explicit, pending, classification, sealed_live, sealed_approved, updated_at)
                     VALUES (?1, ?2, ?3, 1, 'allow', 0, 0, ?4, ?5, ?5, ?6)",
                    params![server, name, owner, classification, sealed, now],
                )
                .map_err(|error| error.to_string())?;
            }
            None => {
                conn.execute(
                    "INSERT INTO mcp_tools (server, tool, owner, enabled, mode, mode_explicit, pending, classification, sealed_live, sealed_approved, updated_at)
                     VALUES (?1, ?2, ?3, 0, ?4, 0, 1, ?5, ?6, '', ?7)",
                    params![server, name, owner, default_mode(classification), classification, sealed, now],
                )
                .map_err(|error| error.to_string())?;
            }
            Some(row) => {
                let (_, enabled, mode, mode_explicit, pending, _, _, sealed_approved) = row;
                let approved_text = if sealed_approved.is_empty() {
                    None
                } else {
                    Some(crypto.decrypt(&owner, sealed_approved)?)
                };
                let (new_enabled, new_pending) = match &approved_text {
                    None => (0i64, 1i64),
                    Some(approved) if *approved == *payload => (*enabled, 0),
                    Some(_) => (0, 1),
                };
                // Sync never recomputes the mode: classification defaults
                // apply at approval time (see `approve_tools`), so a
                // bootstrap `allow` stays until the owner re-approves a
                // pending tool without an explicit mode choice.
                let _ = mode_explicit;
                let new_mode = mode.clone();
                let _ = pending;
                if row.6.is_empty()
                    || crypto.decrypt(&owner, &row.6)? != *payload
                    || new_enabled != *enabled
                    || new_pending != *pending
                    || new_mode != *mode
                    || row.5 != *classification
                {
                    conn.execute(
                        "UPDATE mcp_tools SET enabled = ?1, mode = ?2, pending = ?3, classification = ?4, sealed_live = ?5, updated_at = ?6
                         WHERE server = ?7 AND tool = ?8",
                        params![new_enabled, new_mode, new_pending, classification, sealed, now, server, name],
                    )
                    .map_err(|error| error.to_string())?;
                }
            }
        }
    }
    conn.execute(
        "UPDATE mcp_tool_servers SET updated_at = ?1 WHERE server = ?2",
        params![now, server],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Approve tools: copy their live payload into the approved snapshot,
/// clear pending-review and enable them (stored/explicit mode, else the
/// classification default). Unknown tools fail the whole call (`Err`
/// `"unknown tool"`) before anything is mutated. Already-approved tools
/// keep their enabled state.
pub fn approve_tools(store: &Store, server: &str, tools: &[String]) -> Result<(), String> {
    let crypto = store.crypto().clone();
    let conn = store.lock();
    let Some(owner) = server_owner(&conn, server)? else {
        return fail("unknown tool");
    };
    // Validate all tools exist before mutating anything (same lock hold).
    for tool in tools {
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM mcp_tools WHERE server = ?1 AND tool = ?2",
                params![server, tool],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if exists.is_none() {
            return fail("unknown tool");
        }
    }
    let now = now_ms();
    for tool in tools {
        let row: Option<(i64, String, i64, i64, String, String)> = conn
            .query_row(
                "SELECT enabled, mode, mode_explicit, pending, classification, sealed_live FROM mcp_tools WHERE server = ?1 AND tool = ?2",
                params![server, tool],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((enabled, mode, mode_explicit, pending, classification, sealed_live)) = row else {
            continue;
        };
        if sealed_live.is_empty() {
            continue;
        }
        // Copy the raw live payload string so later sync comparisons
        // against freshly built payloads stay byte-stable.
        let live_text = crypto.decrypt(&owner, &sealed_live)?;
        let approved_sealed = crypto.encrypt(&owner, &live_text)?;
        let was_pending = pending != 0;
        let new_enabled = if was_pending { 1 } else { enabled };
        let new_mode = if mode_explicit != 0 || !was_pending {
            mode
        } else {
            default_mode(&classification).to_string()
        };
        conn.execute(
            "UPDATE mcp_tools SET sealed_approved = ?1, pending = 0, enabled = ?2, mode = ?3, updated_at = ?4
             WHERE server = ?5 AND tool = ?6",
            params![approved_sealed, new_enabled, new_mode, now, server, tool],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Approve only the currently pending-review tools (bulk `{all: true}`).
pub fn approve_all_pending(store: &Store, server: &str) -> Result<usize, String> {
    let pending: Vec<String> = list_tools(store, server)?
        .into_iter()
        .filter(|tool| tool.pending)
        .map(|tool| tool.tool)
        .collect();
    let count = pending.len();
    approve_tools(store, server, &pending)?;
    Ok(count)
}

/// Patch enabled/mode for one tool. Setting a mode is allowed while
/// pending (stored as the owner's preference, applied on approval);
/// enabling a pending tool fails closed (`Err` `"pending tool ..."`).
pub fn patch_tool(
    store: &Store,
    server: &str,
    tool: &str,
    enabled: Option<bool>,
    mode: Option<String>,
) -> Result<ToolPolicy, String> {
    let conn = store.lock();
    if server_owner(&conn, server)?.is_none() {
        return fail("unknown tool");
    }
    let row: Option<ToolRow> = conn
        .query_row(
            "SELECT tool, enabled, mode, mode_explicit, pending, classification, sealed_live, sealed_approved FROM mcp_tools WHERE server = ?1 AND tool = ?2",
            params![server, tool],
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
                ))
            },
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let Some(row) = row else {
        return fail("unknown tool");
    };
    let pending = row.4 != 0;
    if enabled == Some(true) && pending {
        return fail("pending tool cannot be enabled before approval");
    }
    let new_enabled = enabled.unwrap_or(row.1 != 0);
    let new_mode = mode.clone().unwrap_or_else(|| row.2.clone());
    let new_explicit = mode.is_some() || row.3 != 0;
    conn.execute(
        "UPDATE mcp_tools SET enabled = ?1, mode = ?2, mode_explicit = ?3, updated_at = ?4 WHERE server = ?5 AND tool = ?6",
        params![new_enabled as i32, new_mode, new_explicit as i32, now_ms(), server, tool],
    )
    .map_err(|error| error.to_string())?;
    drop(conn);
    get_tool(store, server, tool)?.ok_or_else(|| "unknown tool".to_string())
}

/// Forget the approved snapshot: every stored tool becomes pending and
/// disabled again. The server row is kept/created so the next sync does
/// not bootstrap-approve. Returns the number of tools reset.
pub fn reset_tools(store: &Store, server: &str, owner_hint: &str) -> Result<usize, String> {
    let conn = store.lock();
    let owner = server_owner(&conn, server)?.unwrap_or_else(|| owner_hint.to_string());
    drop(conn);
    let now = now_ms();
    let conn = store.lock();
    conn.execute(
        "INSERT INTO mcp_tool_servers (server, owner, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(server) DO UPDATE SET updated_at = excluded.updated_at",
        params![server, owner, now],
    )
    .map_err(|error| error.to_string())?;
    let changes = conn
        .execute(
            "UPDATE mcp_tools SET sealed_approved = '', pending = 1, enabled = 0, updated_at = ?1 WHERE server = ?2",
            params![now, server],
        )
        .map_err(|error| error.to_string())?;
    Ok(changes)
}

/// Remove every tool-policy row for a server (API server deletion).
pub fn delete_server(store: &Store, server: &str) -> Result<(), String> {
    let conn = store.lock();
    conn.execute("DELETE FROM mcp_tools WHERE server = ?1", params![server])
        .map_err(|error| error.to_string())?;
    conn.execute(
        "DELETE FROM mcp_tool_servers WHERE server = ?1",
        params![server],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = conn
            .prepare(
                "SELECT server, tool, owner, sealed_live || char(0) || sealed_approved FROM mcp_tools",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    for (server, tool, owner, combined) in rows {
        let (live, approved) = combined
            .split_once(char::from(0))
            .unwrap_or((combined.as_str(), ""));
        let reseal = |sealed: &str| -> Result<String, String> {
            if sealed.is_empty() {
                Ok(String::new())
            } else {
                Ok(new.encrypt(&owner, &old.decrypt(&owner, sealed)?)?)
            }
        };
        conn.execute(
            "UPDATE mcp_tools SET sealed_live = ?1, sealed_approved = ?2 WHERE server = ?3 AND tool = ?4",
            params![reseal(live)?, reseal(approved)?, server, tool],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}
