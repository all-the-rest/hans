//! Owner-scoped user MCP server storage (issue #103, Phase 1).
//!
//! One shared SQLite file, ownership as a column — exactly like sessions,
//! automations and policies. There is deliberately no column for `command`,
//! `args`, `env`, `permission`, `principalSecret`, `sandbox*` or `managedBy`:
//! a user server is HTTPS-only and has no process to configure.
//!
//! The URL and the credential are sealed with the OWNER key and an AEAD AAD
//! that binds `(owner, name, field)` (`Crypto::encrypt_ns`). A row copied to
//! another owner, renamed or moved to another field fails to open. Credentials
//! are write-only from the API's point of view: no method here serializes one
//! into an inventory record; the internal `config_for`/`configs` helpers exist
//! only so the runtime can connect.

use crate::config::{valid_header_name, valid_mcp_server_name, McpAuthConfig, McpServerConfig};
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::mcp_egress::validate_url;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

/// Owner quotas decided in issue #103. The store enforces the per-user server
/// count as a defense in depth; the runtime enforces the concurrent-connection
/// cap (`mcp::user_slots`) and the HTTP API reports all three.
pub const MAX_SERVERS_PER_USER: usize = 10;
pub const MAX_CONCURRENT_PER_USER: usize = 8;
pub const IDLE_TTL_SECONDS: u64 = 3600;

const NS_URL: &str = "user-mcp:url";
const NS_AUTH: &str = "user-mcp:auth";

/// Sanitized row. No URL, no credential, no tool schema — safe to serialize
/// by a future HTTP handler without further scrubbing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserServerInfo {
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewUserServer<'a> {
    pub name: &'a str,
    pub url: &'a str,
    pub description: Option<&'a str>,
    pub enabled: bool,
    pub auth: Option<&'a McpAuthConfig>,
}

#[derive(Clone, Debug, Default)]
pub struct UserServerPatch<'a> {
    pub url: Option<&'a str>,
    /// `Some(None)` clears the description; `None` leaves it unchanged.
    pub description: Option<Option<&'a str>>,
    pub enabled: Option<bool>,
}

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_mcp_servers (
           username TEXT NOT NULL,
           name TEXT NOT NULL,
           url TEXT NOT NULL DEFAULT '',
           description TEXT,
           auth TEXT,
           enabled INTEGER NOT NULL DEFAULT 1,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           PRIMARY KEY (username, name)
         );
         CREATE INDEX IF NOT EXISTS user_mcp_servers_user_idx
           ON user_mcp_servers(username, name);
         CREATE TABLE IF NOT EXISTS user_mcp_owner_sequence (
           username TEXT PRIMARY KEY,
           next INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS user_mcp_meta (
           key TEXT PRIMARY KEY,
           value INTEGER NOT NULL
         );",
    )
    .map_err(|error| format!("cannot initialise user MCP schema: {error}"))?;
    migrate_global_sequence(conn)?;
    seed_version_floor(conn)
}

/// Backfill the owner-less version floor once on databases that were already
/// migrated before it existed (v0.14.0 created the per-owner sequence but not
/// the meta row). Independent of the legacy global table: the floor is the
/// highest version any owner counter or surviving server row already carries,
/// so a wipe cannot make a later row reuse one of them. Monotonic upsert, so a
/// concurrent process can only raise it.
fn seed_version_floor(conn: &Connection) -> Result<(), String> {
    conn.execute(
        "INSERT INTO user_mcp_meta (key, value)
         SELECT 'version_floor', MAX(
             COALESCE((SELECT MAX(next) FROM user_mcp_owner_sequence), 0),
             COALESCE((SELECT MAX(updated_at) FROM user_mcp_servers), 0))
         WHERE NOT EXISTS (SELECT 1 FROM user_mcp_meta WHERE key = 'version_floor')
         ON CONFLICT(key) DO UPDATE SET value = MAX(value, excluded.value)",
        [],
    )
    .map_err(|error| format!("cannot seed user MCP version floor: {error}"))?;
    Ok(())
}

/// Pre-per-owner sequence databases keep one global counter. Fold it into
/// every owner's counter (never below an existing row's version) before
/// dropping it, so an upgraded database cannot hand out a version twice.
///
/// The floor is also kept in the owner-less `user_mcp_meta` row: an owner
/// whose servers were all deleted has no row to seed from, and the generic
/// account wipe removes the per-owner counter rows (they carry a `username`
/// column) while it can never remove the meta row.
fn migrate_global_sequence(conn: &Connection) -> Result<(), String> {
    let legacy: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
                            WHERE type = 'table' AND name = 'user_mcp_sequence')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("cannot inspect user MCP sequence: {error}"))?;
    if !legacy {
        return Ok(());
    }
    let floor: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(next), 0) FROM user_mcp_sequence",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("cannot read user MCP sequence: {error}"))?;
    conn.execute(
        "INSERT INTO user_mcp_owner_sequence (username, next)
         SELECT username, MAX(MAX(?1, updated_at + 1))
         FROM user_mcp_servers WHERE username IS NOT NULL GROUP BY username
         ON CONFLICT(username) DO UPDATE SET next = MAX(next, excluded.next)",
        params![floor],
    )
    .map_err(|error| format!("cannot migrate user MCP sequence: {error}"))?;
    conn.execute(
        "INSERT INTO user_mcp_meta (key, value) VALUES ('version_floor', ?1)
         ON CONFLICT(key) DO UPDATE SET value = MAX(value, excluded.value)",
        params![floor],
    )
    .map_err(|error| format!("cannot migrate user MCP sequence: {error}"))?;
    conn.execute("DROP TABLE user_mcp_sequence", [])
        .map_err(|error| format!("cannot drop user MCP sequence: {error}"))?;
    Ok(())
}

/// Monotonic per-owner row version, in one atomic upsert statement so a
/// second process can never hand out the same value. It lives in its own
/// table so a physical delete (or `wipe_user`/`delete_all`) can never hand the
/// same version to a recreated row: every write consumes the next value. The
/// value is also at least the wall clock, so it stays a sensible `updatedAt`,
/// never goes backwards when the clock does, and never reuses a version an
/// existing row already carries (a clock that was ahead once must not make a
/// fresh sequence collide). Per owner, so the gaps between one user's own
/// versions do not reveal other tenants' write volume.
///
/// The legacy floor in `user_mcp_meta` is owner-less on purpose: a full
/// account wipe (`user_wipe::wipe_store`) removes the per-owner counter row
/// because it is owner state, but the floor survives it. After such a wipe a
/// re-created name starts from `max(clock, floor + 1)`; versions issued after
/// the migration can be reused only then. In-memory proposals are dropped
/// with the owner (an apply already in flight holds its own clone), so the
/// registry never hands a stale `pre_state` to a later write.
fn bump_version(conn: &Connection, owner: &str, now: i64) -> Result<i64, String> {
    conn.query_row(
        "INSERT INTO user_mcp_owner_sequence (username, next)
         VALUES (?1, MAX(?2, COALESCE(
             (SELECT value FROM user_mcp_meta WHERE key = 'version_floor'), 0) + 1,
             COALESCE((SELECT MAX(updated_at) FROM user_mcp_servers WHERE username = ?1), 0) + 1))
         ON CONFLICT(username) DO UPDATE SET next = MAX(
             ?2,
             next + 1,
             COALESCE((SELECT value FROM user_mcp_meta WHERE key = 'version_floor'), 0) + 1,
             COALESCE((SELECT MAX(updated_at) FROM user_mcp_servers WHERE username = ?1), 0) + 1)
         RETURNING next",
        params![owner, now],
        |row| row.get(0),
    )
    .map_err(|error| error.to_string())
}

fn namespace(field: &str, name: &str) -> String {
    format!("user-mcp:{name}:{field}")
}

fn seal(
    crypto: &Crypto,
    owner: &str,
    name: &str,
    field: &str,
    value: &str,
) -> Result<String, String> {
    crypto.encrypt_ns(owner, &namespace(field, name), value)
}

fn open(
    crypto: &Crypto,
    owner: &str,
    name: &str,
    field: &str,
    stored: &str,
) -> Result<String, String> {
    crypto.decrypt_ns(owner, &namespace(field, name), stored)
}

fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || !valid_mcp_server_name(name) {
        return Err("invalid user MCP server name".to_string());
    }
    Ok(())
}

fn valid_description(description: Option<&str>) -> Result<(), String> {
    if let Some(text) = description {
        if text.chars().count() > 512 || text.chars().any(char::is_control) {
            return Err(
                "user MCP server description must be a string of at most 512 characters"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Validate the COMPLETE credential shape (`kind`, `name`, `value`) before a
/// caller chooses between clearing and setting: `{"kind":"none","value":…}`
/// is invalid, never a silent clear.
pub(crate) fn valid_auth(auth: &McpAuthConfig) -> Result<(), String> {
    let value = auth.value.as_deref();
    match auth.kind.as_str() {
        "none" => {
            if value.is_some() || auth.name.is_some() {
                return Err("user MCP server auth none must not carry name or value".to_string());
            }
        }
        "bearer" => {
            if auth.name.is_some() {
                return Err("user MCP server auth bearer must not carry a header name".to_string());
            }
            if !value.is_some_and(|v| {
                !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control)
            }) {
                return Err(
                    "user MCP server auth value must be a non-empty string of at most 4096 bytes"
                        .to_string(),
                );
            }
        }
        "header" => {
            if auth
                .name
                .as_deref()
                .is_some_and(|name| !valid_header_name(name))
            {
                return Err("user MCP server auth name must be a valid header name".to_string());
            }
            if !value.is_some_and(|v| {
                !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control)
            }) {
                return Err(
                    "user MCP server auth value must be a non-empty string of at most 4096 bytes"
                        .to_string(),
                );
            }
        }
        _ => return Err("user MCP server auth kind must be none, header or bearer".to_string()),
    }
    Ok(())
}

fn auth_json(auth: &McpAuthConfig) -> String {
    json!({
        "kind": auth.kind,
        "name": auth.name,
        "value": auth.value,
    })
    .to_string()
}

fn auth_from_json(text: &str) -> Result<McpAuthConfig, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|_| "invalid stored user MCP auth".to_string())?;
    Ok(McpAuthConfig {
        kind: value
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string(),
        name: value
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string),
        value: value
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn info_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserServerInfo> {
    Ok(UserServerInfo {
        name: row.get(0)?,
        description: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

const INFO_COLUMNS: &str = "name, description, enabled, created_at, updated_at";

pub fn count_for(store: &Store, owner: &str) -> Result<usize, String> {
    let conn = store.lock();
    conn.query_row(
        "SELECT COUNT(*) FROM user_mcp_servers WHERE username = ?1",
        params![owner],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count as usize)
    .map_err(|error| error.to_string())
}

pub fn exists(store: &Store, owner: &str, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM user_mcp_servers WHERE username = ?1 AND name = ?2)",
        params![owner, name],
        |row| row.get::<_, bool>(0),
    )
    .map_err(|error| error.to_string())
}

/// Operator-side reservation check: does ANY owner use this server name?
/// Used by the admin create route so the namespace is reserved in both
/// directions, without revealing which owner holds the name.
pub fn exists_any_owner(store: &Store, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM user_mcp_servers WHERE name = ?1)",
        params![name],
        |row| row.get::<_, bool>(0),
    )
    .map_err(|error| error.to_string())
}

pub fn list(store: &Store, owner: &str) -> Result<Vec<UserServerInfo>, String> {
    let conn = store.lock();
    let mut statement = conn
        .prepare(&format!(
            "SELECT {INFO_COLUMNS} FROM user_mcp_servers WHERE username = ?1 ORDER BY name"
        ))
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(params![owner], info_from_row)
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

/// User-wipe hook (like `wipe_user_policy`): removes every row owned by the
/// user, so no sealed credential outlives its owner.
pub fn wipe_user(store: &Store, owner: &str) -> Result<(), String> {
    let conn = store.lock();
    conn.execute(
        "DELETE FROM user_mcp_servers WHERE username = ?1",
        params![owner],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

/// Global admin removal. Returns the number of removed rows.
pub fn delete_all(store: &Store) -> Result<usize, String> {
    let conn = store.lock();
    conn.execute("DELETE FROM user_mcp_servers", [])
        .map_err(|error| error.to_string())
}

#[path = "user_mcp_write.rs"]
mod write_impl;
pub use write_impl::{clear_credential, delete, insert, set_credential, update};

#[path = "user_mcp_config.rs"]
mod config_impl;
pub use config_impl::rekey;
pub(crate) use config_impl::{config_for, configs};

#[cfg(test)]
#[path = "user_mcp_store_tests.rs"]
mod tests;
