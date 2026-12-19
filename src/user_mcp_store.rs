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
         );",
    )
    .map_err(|error| format!("cannot initialise user MCP schema: {error}"))?;
    migrate_global_sequence(conn)
}

/// Pre-per-owner sequence databases keep one global counter. Fold it into
/// every owner's counter (never below an existing row's version) before
/// dropping it, so an upgraded database cannot hand out a version twice.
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
fn bump_version(conn: &Connection, owner: &str, now: i64) -> Result<i64, String> {
    conn.query_row(
        "INSERT INTO user_mcp_owner_sequence (username, next)
         VALUES (?1, MAX(?2, COALESCE(
             (SELECT MAX(updated_at) FROM user_mcp_servers WHERE username = ?1), 0) + 1))
         ON CONFLICT(username) DO UPDATE SET next = MAX(
             ?2,
             next + 1,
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

pub fn insert(
    store: &Store,
    owner: &str,
    new: &NewUserServer<'_>,
) -> Result<UserServerInfo, String> {
    valid_name(new.name)?;
    validate_url(new.url)?;
    valid_description(new.description)?;
    if let Some(auth) = new.auth {
        valid_auth(auth)?;
    }
    let conn = store.lock();
    let (count, existing): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(CASE WHEN name = ?2 THEN 1 ELSE 0 END), 0)
               FROM user_mcp_servers WHERE username = ?1",
            params![owner, new.name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| error.to_string())?;
    // An existing row wins over the quota: a crash retry at exactly the cap
    // must converge on the created row, not look like a transient error.
    if existing != 0 {
        return Err("user MCP server already exists".to_string());
    }
    if count as usize >= MAX_SERVERS_PER_USER {
        return Err("user MCP server quota exceeded".to_string());
    }
    let crypto = store.crypto();
    let url = seal(crypto, owner, new.name, NS_URL, new.url)?;
    let auth = match new.auth {
        Some(auth) => Some(seal(crypto, owner, new.name, NS_AUTH, &auth_json(auth))?),
        None => None,
    };
    let created_at = now_ms();
    // `updated_at` is the row version a proposal is bound to: it comes from a
    // sequence that deletes cannot reset.
    let version = bump_version(&conn, owner, created_at)?;
    conn.execute(
        "INSERT INTO user_mcp_servers
           (username, name, url, description, auth, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            owner,
            new.name,
            url,
            new.description,
            auth,
            i64::from(new.enabled),
            created_at,
            version
        ],
    )
    .map_err(|error| {
        if error.to_string().contains("UNIQUE") {
            "user MCP server already exists".to_string()
        } else {
            error.to_string()
        }
    })?;
    Ok(UserServerInfo {
        name: new.name.to_string(),
        description: new.description.map(str::to_string),
        enabled: new.enabled,
        created_at,
        updated_at: version,
    })
}

pub fn update(
    store: &Store,
    owner: &str,
    name: &str,
    patch: &UserServerPatch<'_>,
) -> Result<Option<UserServerInfo>, String> {
    if let Some(url) = patch.url {
        validate_url(url)?;
    }
    if let Some(description) = patch.description {
        valid_description(description)?;
    }
    let conn = store.lock();
    let sealed_url = match patch.url {
        Some(url) => Some(seal(store.crypto(), owner, name, NS_URL, url)?),
        None => None,
    };
    let now = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET
               url = COALESCE(?3, url),
               description = CASE WHEN ?4 THEN ?5 ELSE description END,
               enabled = COALESCE(?6, enabled),
               updated_at = ?7
             WHERE username = ?1 AND name = ?2",
            params![
                owner,
                name,
                sealed_url,
                patch.description.is_some(),
                patch.description.flatten(),
                patch.enabled.map(i64::from),
                now
            ],
        )
        .map_err(|error| error.to_string())?;
    if changed == 0 {
        return Ok(None);
    }
    let mut statement = conn
        .prepare(&format!(
            "SELECT {INFO_COLUMNS} FROM user_mcp_servers WHERE username = ?1 AND name = ?2"
        ))
        .map_err(|error| error.to_string())?;
    statement
        .query_row(params![owner, name], info_from_row)
        .optional()
        .map_err(|error| error.to_string())
}

/// Write-only from the API's perspective: the credential is sealed and never
/// returned. There is intentionally no public read counterpart.
pub fn set_credential(
    store: &Store,
    owner: &str,
    name: &str,
    auth: &McpAuthConfig,
) -> Result<bool, String> {
    valid_auth(auth)?;
    let conn = store.lock();
    let sealed = seal(store.crypto(), owner, name, NS_AUTH, &auth_json(auth))?;
    let version = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET auth = ?3, updated_at = ?4
             WHERE username = ?1 AND name = ?2",
            params![owner, name, sealed, version],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
}

pub fn clear_credential(store: &Store, owner: &str, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    let version = bump_version(&conn, owner, now_ms())?;
    let changed = conn
        .execute(
            "UPDATE user_mcp_servers SET auth = NULL, updated_at = ?3
             WHERE username = ?1 AND name = ?2",
            params![owner, name, version],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
}

pub fn delete(store: &Store, owner: &str, name: &str) -> Result<bool, String> {
    let conn = store.lock();
    let changed = conn
        .execute(
            "DELETE FROM user_mcp_servers WHERE username = ?1 AND name = ?2",
            params![owner, name],
        )
        .map_err(|error| error.to_string())?;
    Ok(changed != 0)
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

fn config_from_row(
    crypto: &Crypto,
    owner: &str,
    name: &str,
    sealed_url: &str,
    description: Option<String>,
    auth: Option<String>,
) -> Result<McpServerConfig, String> {
    let url = open(crypto, owner, name, NS_URL, sealed_url)?;
    let auth = match auth {
        Some(text) if !text.is_empty() => {
            Some(auth_from_json(&open(crypto, owner, name, NS_AUTH, &text)?)?)
        }
        _ => None,
    };
    Ok(McpServerConfig {
        name: name.to_string(),
        command: None,
        args: Vec::new(),
        env: Default::default(),
        url: Some(url),
        permission: None,
        description,
        managed_by: None,
        auth,
        principal_secret: None,
        idle_ttl_seconds: Some(IDLE_TTL_SECONDS),
        sandbox: false,
        sandbox_env: Vec::new(),
        sandbox_allow_network: false,
        hardened_egress: true,
    })
}

/// Internal runtime helper: contains decrypted credentials, never serialize.
/// Used by the user-server HTTP routes (secret scrubbing) and tests.
pub(crate) fn config_for(
    store: &Store,
    owner: &str,
    name: &str,
) -> Result<Option<McpServerConfig>, String> {
    let conn = store.lock();
    let row: Option<(String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT url, description, auth FROM user_mcp_servers
             WHERE username = ?1 AND name = ?2",
            params![owner, name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    match row {
        None => Ok(None),
        Some((url, description, auth)) => Ok(Some(config_from_row(
            store.crypto(),
            owner,
            name,
            &url,
            description,
            auth,
        )?)),
    }
}

/// Internal runtime helper for bootstrap/reconcile: decrypted rows for every
/// owner, keyed by owner. Never serialize or log the returned configs.
pub(crate) fn configs(store: &Store) -> Result<Vec<(String, McpServerConfig, bool)>, String> {
    let conn = store.lock();
    let mut statement = conn
        .prepare(
            "SELECT username, name, url, description, auth, enabled FROM user_mcp_servers
             ORDER BY username, name",
        )
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)? != 0,
            ))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    let crypto = store.crypto();
    rows.into_iter()
        .map(|(owner, name, url, description, auth, enabled)| {
            config_from_row(crypto, &owner, &name, &url, description, auth)
                .map(|config| (owner, config, enabled))
        })
        .collect()
}

/// Re-encrypt every sealed field in the caller's transaction, so a failure
/// never leaves half-migrated ciphertext.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let mut statement = conn
        .prepare("SELECT username, name, url, auth FROM user_mcp_servers")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    drop(statement);
    for (owner, name, url, auth) in rows {
        let url = seal(
            new,
            &owner,
            &name,
            NS_URL,
            &open(old, &owner, &name, NS_URL, &url)?,
        )?;
        let auth = match auth {
            Some(text) if !text.is_empty() => Some(seal(
                new,
                &owner,
                &name,
                NS_AUTH,
                &open(old, &owner, &name, NS_AUTH, &text)?,
            )?),
            _ => None,
        };
        conn.execute(
            "UPDATE user_mcp_servers SET url = ?3, auth = ?4
             WHERE username = ?1 AND name = ?2",
            params![owner, name, url, auth],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "user_mcp_store_tests.rs"]
mod tests;
