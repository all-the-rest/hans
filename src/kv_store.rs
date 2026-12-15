//! Persistent per-user key-value storage for psychoscript (issue #67).
//!
//! Two namespace kinds share one table: an automation's own namespace
//! (the automation id) and the reserved `global` namespace shared by all
//! of the owner's automations and chat `code` programs. Values are
//! structured JSON, sealed with the owner's key and AEAD-bound to
//! `hans1:<username>:<namespace>`, so a row copied to another user or
//! renamed into another namespace cannot be opened. Values are never
//! logged or audited; only namespace/key metadata exist outside the seal.

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Value};

pub const GLOBAL_NAMESPACE: &str = "global";
pub const MAX_KEY_LEN: usize = 128;
pub const DEFAULT_MAX_VALUE_BYTES: u64 = 64 * 1024;
pub const DEFAULT_MAX_KEYS_PER_NAMESPACE: u64 = 200;
pub const DEFAULT_MAX_TOTAL_BYTES_PER_USER: u64 = 1024 * 1024;

/// Fail-closed operator switch plus budgets, mirroring `functions`:
/// disabled by default (`storage.enabled` unset means the psychoscript
/// globals fail with `storage is disabled` and the HTTP cleanup routes
/// answer 403). Limits are hard errors, never silent truncation.
#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub enabled: bool,
    pub max_value_bytes: u64,
    pub max_keys_per_namespace: u64,
    pub max_total_bytes_per_user: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
            max_keys_per_namespace: DEFAULT_MAX_KEYS_PER_NAMESPACE,
            max_total_bytes_per_user: DEFAULT_MAX_TOTAL_BYTES_PER_USER,
        }
    }
}

fn bounded(
    input: Option<&Value>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match input {
        None => Ok(default),
        Some(Value::Number(number)) => match number.as_i64() {
            Some(value) if (min as i64..=max as i64).contains(&value) => Ok(value as u64),
            _ => Err(format!("storage.{key} must be between {min} and {max}")),
        },
        Some(_) => Err(format!("storage.{key} must be an integer")),
    }
}

/// Strict shape: unknown keys inside `storage` are rejected, wrong types
/// are errors, missing keys keep the safe defaults.
pub fn parse_config(root: &Value) -> Result<StorageConfig, String> {
    let input = root.get("storage");
    if let Some(object) = input.and_then(Value::as_object) {
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "enabled" | "maxValueBytes" | "maxKeysPerNamespace" | "maxTotalBytesPerUser"
            ) {
                return Err(format!("storage.{key} is not a known setting"));
            }
        }
    } else if input.is_some() {
        return Err("storage must be an object".to_string());
    }
    let enabled = match input.and_then(|value| value.get("enabled")) {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("storage.enabled must be a boolean".to_string()),
    };
    let get = |key: &str| input.and_then(|value| value.get(key));
    Ok(StorageConfig {
        enabled,
        max_value_bytes: bounded(
            get("maxValueBytes"),
            "maxValueBytes",
            DEFAULT_MAX_VALUE_BYTES,
            1,
            1_048_576,
        )?,
        max_keys_per_namespace: bounded(
            get("maxKeysPerNamespace"),
            "maxKeysPerNamespace",
            DEFAULT_MAX_KEYS_PER_NAMESPACE,
            1,
            10_000,
        )?,
        max_total_bytes_per_user: bounded(
            get("maxTotalBytesPerUser"),
            "maxTotalBytesPerUser",
            DEFAULT_MAX_TOTAL_BYTES_PER_USER,
            1,
            67_108_864,
        )?,
    })
}

/// Keys are identifier-ish: `^[A-Za-z0-9._-]{1,128}$` (no empty, no
/// control characters, no path separators, never truncated).
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_key(key: &str) -> Result<(), String> {
    if valid_key(key) {
        Ok(())
    } else {
        Err(format!(
            "storage key must match ^[A-Za-z0-9._-]{{1,{MAX_KEY_LEN}}}$"
        ))
    }
}

/// A namespace is the reserved `global` or an automation id (`aut_…`).
pub fn valid_namespace(namespace: &str) -> bool {
    if namespace == GLOBAL_NAMESPACE {
        return true;
    }
    let Some(rest) = namespace.strip_prefix("aut_") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 64
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn validate_namespace(namespace: &str) -> Result<(), String> {
    if valid_namespace(namespace) {
        Ok(())
    } else {
        Err("invalid storage namespace".to_string())
    }
}

fn new_id() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut out = String::with_capacity(bytes.len() * 2 + 4);
    out.push_str("kv_");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Schema creation is idempotent and runs on every `Store::open`.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS kv_store (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           namespace TEXT NOT NULL,
           key TEXT NOT NULL,
           value TEXT NOT NULL DEFAULT '',
           value_bytes INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL
         );
         CREATE UNIQUE INDEX IF NOT EXISTS kv_store_unique_idx
           ON kv_store(username, namespace, key);
         CREATE INDEX IF NOT EXISTS kv_store_user_idx
           ON kv_store(username, namespace, key);",
    )
    .map_err(|error| format!("cannot initialise storage schema: {error}"))
}

/// Re-encrypt KV values with a new key, inside the caller's transaction.
/// Namespace and owner stay part of the AAD on both sides.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, namespace, value FROM kv_store")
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
    for (id, owner, namespace, sealed) in &rows {
        let plaintext = old.decrypt_ns(owner, namespace, sealed)?;
        let value = new.encrypt_ns(owner, namespace, &plaintext)?;
        conn.execute(
            "UPDATE kv_store SET value=?1 WHERE id=?2",
            params![value, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Delete every row of one owner namespace inside the caller's
/// transaction (automation-delete cascade, #67). A foreign automation
/// delete never reaches here because the automation row delete matched
/// zero rows first.
pub fn delete_namespace_tx(
    conn: &Transaction<'_>,
    username: &str,
    namespace: &str,
) -> Result<usize, String> {
    let changes = conn
        .execute(
            "DELETE FROM kv_store WHERE username=?1 AND namespace=?2",
            params![username, namespace],
        )
        .map_err(|error| error.to_string())?;
    Ok(changes)
}

/// Metadata-only row for the HTTP cleanup view: never carries a value.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KvMeta {
    pub key: String,
    pub namespace: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Store {
    /// Read one value as structured JSON; `None` when the key is absent.
    /// Foreign rows are invisible (owner scope), copied rows fail AEAD.
    pub fn kv_get(
        &self,
        username: &str,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Value>, String> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let conn = self.lock();
        let sealed: Option<String> = conn
            .query_row(
                "SELECT value FROM kv_store \
                 WHERE username=?1 AND namespace=?2 AND key=?3",
                params![username, namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        match sealed {
            None => Ok(None),
            Some(sealed) => {
                let plaintext = self.crypto().decrypt_ns(username, namespace, &sealed)?;
                let value: Value = serde_json::from_str(&plaintext)
                    .map_err(|_| "stored storage value is not valid JSON".to_string())?;
                Ok(Some(value))
            }
        }
    }

    /// Insert or replace one JSON value. The serialized (compact JSON)
    /// size, the per-namespace key count and the per-user total are all
    /// checked inside one IMMEDIATE transaction, so concurrent writers
    /// cannot race past a budget; replacing a key swaps its old size
    /// out of the total. Violations are errors, never truncation.
    pub fn kv_set(
        &self,
        username: &str,
        namespace: &str,
        key: &str,
        value: &Value,
        config: &StorageConfig,
    ) -> Result<(), String> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let plaintext = serde_json::to_string(value)
            .map_err(|_| "storage value is not JSON serializable".to_string())?;
        let size = plaintext.len() as u64;
        if size > config.max_value_bytes {
            return Err(format!(
                "storage value must be <= {} bytes",
                config.max_value_bytes
            ));
        }
        let sealed = self.crypto().encrypt_ns(username, namespace, &plaintext)?;
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let old_size: Option<i64> = tx
            .query_row(
                "SELECT value_bytes FROM kv_store \
                 WHERE username=?1 AND namespace=?2 AND key=?3",
                params![username, namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let (total, ns_count): (i64, i64) = tx
            .query_row(
                "SELECT \
                   (SELECT COALESCE(SUM(value_bytes),0) FROM kv_store WHERE username=?1), \
                   (SELECT COUNT(*) FROM kv_store WHERE username=?1 AND namespace=?2)",
                params![username, namespace],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| error.to_string())?;
        let is_new = old_size.is_none();
        let new_total = total as u64 - old_size.unwrap_or(0) as u64 + size;
        if new_total > config.max_total_bytes_per_user {
            return Err(format!(
                "storage total for this user would exceed {} bytes",
                config.max_total_bytes_per_user
            ));
        }
        if is_new && ns_count as u64 >= config.max_keys_per_namespace {
            return Err(format!(
                "storage key limit reached for this namespace (max {} keys)",
                config.max_keys_per_namespace
            ));
        }
        tx.execute(
            "INSERT INTO kv_store \
             (id, username, namespace, key, value, value_bytes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
             ON CONFLICT(username, namespace, key) DO UPDATE SET \
               value = excluded.value, value_bytes = excluded.value_bytes, \
               updated_at = excluded.updated_at",
            params![new_id(), username, namespace, key, sealed, size as i64, now],
        )
        .map_err(|error| error.to_string())?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Delete one key; `true` when a row existed.
    pub fn kv_delete(&self, username: &str, namespace: &str, key: &str) -> Result<bool, String> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let changes = self
            .lock()
            .execute(
                "DELETE FROM kv_store WHERE username=?1 AND namespace=?2 AND key=?3",
                params![username, namespace, key],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    /// Sorted key names of one namespace; values are never read here.
    pub fn kv_keys(&self, username: &str, namespace: &str) -> Result<Vec<String>, String> {
        validate_namespace(namespace)?;
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT key FROM kv_store \
                 WHERE username=?1 AND namespace=?2 ORDER BY key",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, namespace], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(rows)
    }

    /// Metadata rows (oldest first, then key) for owner cleanup views.
    /// The sealed value column is not selected.
    pub fn kv_list_meta(&self, username: &str, namespace: &str) -> Result<Vec<KvMeta>, String> {
        validate_namespace(namespace)?;
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT key, namespace, created_at, updated_at FROM kv_store \
                 WHERE username=?1 AND namespace=?2 ORDER BY created_at, key",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username, namespace], |row| {
                Ok(KvMeta {
                    key: row.get(0)?,
                    namespace: row.get(1)?,
                    created_at: row.get(2)?,
                    updated_at: row.get(3)?,
                })
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(rows)
    }

    /// Delete every row of the caller's namespace; returns the count.
    pub fn kv_purge(&self, username: &str, namespace: &str) -> Result<usize, String> {
        validate_namespace(namespace)?;
        let changes = self
            .lock()
            .execute(
                "DELETE FROM kv_store WHERE username=?1 AND namespace=?2",
                params![username, namespace],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes)
    }

    /// Compact JSON view of metadata, for handlers that need `Value`.
    pub fn kv_meta_json(&self, username: &str, namespace: &str) -> Result<Value, String> {
        let items = self.kv_list_meta(username, namespace)?;
        Ok(json!({"data": items}))
    }
}
