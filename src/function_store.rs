//! Persistence for named, per-user psychoscript functions (issue #44).
//! Mirrors `automation_store`: the source is sealed with the owner key and
//! AEAD-bound to the username, so a row copied to another user fails to open.
//! Name and project are plaintext identifiers (validated, no secrets).

use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::sync::MutexGuard;

pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

fn open(crypto: &Crypto, owner: &str, stored: &str) -> Result<String, String> {
    crypto.decrypt(owner, stored)
}

fn seal(crypto: &Crypto, owner: &str, value: &str) -> Result<String, String> {
    crypto.encrypt(owner, value)
}

fn new_id() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut out = String::with_capacity(bytes.len() * 2 + 4);
    out.push_str("fun_");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_name(name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err("name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$".to_string())
    }
}

/// Empty (default scope) or the name charset, at most 100 chars.
pub fn valid_project(project: &str) -> bool {
    if project.is_empty() {
        return true;
    }
    let bytes = project.as_bytes();
    bytes.len() <= 100
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_project(project: &str) -> Result<(), String> {
    if valid_project(project) {
        Ok(())
    } else {
        Err("project must be empty or match ^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$".to_string())
    }
}

pub fn validate_source(source: &str) -> Result<(), String> {
    if source.trim().is_empty() {
        return Err("source must not be empty".to_string());
    }
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!("source must be <= {MAX_SOURCE_BYTES} bytes"));
    }
    Ok(())
}

/// Schema creation is idempotent and runs on every `Store::open`.
pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_functions (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           project TEXT NOT NULL DEFAULT '',
           name TEXT NOT NULL,
           source TEXT NOT NULL DEFAULT '',
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           call_count INTEGER NOT NULL DEFAULT 0,
           last_called_at INTEGER
         );
         CREATE UNIQUE INDEX IF NOT EXISTS user_functions_unique_idx
           ON user_functions(username, project, name);
         CREATE INDEX IF NOT EXISTS user_functions_user_idx
           ON user_functions(username, project, name);",
    )
    .map_err(|error| format!("cannot initialise function schema: {error}"))
}

/// Re-encrypt function sources with a new key, inside the caller's transaction.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, source FROM user_functions")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        rows
    };
    for (id, owner, source) in &rows {
        let value = new.encrypt(owner, &old.decrypt(owner, source)?)?;
        conn.execute(
            "UPDATE user_functions SET source=?1 WHERE id=?2",
            params![value, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Owner-scoped record. `source` is `Some` only on owner reads that need the
/// body (get / upsert result); list rows carry metadata only.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredFunction {
    pub id: String,
    pub username: String,
    pub project: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub call_count: i64,
    pub last_called_at: Option<i64>,
}

type MetaRow = (String, String, String, String, i64, i64, i64, Option<i64>);

fn meta_from(row: MetaRow) -> StoredFunction {
    let (id, username, project, name, created_at, updated_at, call_count, last_called_at) = row;
    StoredFunction {
        id,
        username,
        project,
        name,
        source: None,
        created_at,
        updated_at,
        call_count,
        last_called_at,
    }
}

fn meta_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MetaRow> {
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
}

const META_COLUMNS: &str =
    "id, username, project, name, created_at, updated_at, call_count, last_called_at";

fn upsert_row(
    conn: &Connection,
    username: &str,
    project: &str,
    name: &str,
    sealed: &str,
    now: i64,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO user_functions
         (id, username, project, name, source, created_at, updated_at, call_count, last_called_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 0, NULL)
         ON CONFLICT(username, project, name) DO UPDATE SET
           source = excluded.source, updated_at = excluded.updated_at",
        params![new_id(), username, project, name, sealed, now],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

impl Store {
    /// Insert or replace the source for `(username, project, name)`; an
    /// existing id, `created_at` and call counters survive an update.
    pub fn upsert_function(
        &self,
        username: &str,
        project: &str,
        name: &str,
        source: &str,
    ) -> Result<StoredFunction, String> {
        validate_name(name)?;
        validate_project(project)?;
        validate_source(source)?;
        let sealed = seal(self.crypto(), username, source)?;
        let now = now_ms();
        {
            let conn = self.lock();
            upsert_row(&conn, username, project, name, &sealed, now)?;
        }
        self.get_function_by_name(username, project, name)?
            .ok_or_else(|| "function was not stored".to_string())
    }

    /// Like [`Self::upsert_function`], but a *new* `(project, name)` is only
    /// inserted when the user's count is still below `max_per_user`. The
    /// existence check, count and insert run in one `BEGIN IMMEDIATE`
    /// transaction under the store lock, so racing saves by the same user
    /// cannot both pass a stale count and overshoot the cap (quota
    /// hardening, not a security boundary; updates never count).
    pub fn upsert_function_limited(
        &self,
        username: &str,
        project: &str,
        name: &str,
        source: &str,
        max_per_user: u32,
    ) -> Result<StoredFunction, String> {
        validate_name(name)?;
        validate_project(project)?;
        validate_source(source)?;
        let sealed = seal(self.crypto(), username, source)?;
        let now = now_ms();
        {
            let mut conn = self.lock();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_functions \
                     WHERE username=?1 AND project=?2 AND name=?3)",
                    params![username, project, name],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if !exists {
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM user_functions WHERE username=?1",
                        params![username],
                        |row| row.get(0),
                    )
                    .map_err(|error| error.to_string())?;
                if count >= max_per_user as i64 {
                    return Err(format!(
                        "function limit reached (maxPerUser = {max_per_user})"
                    ));
                }
            }
            upsert_row(&tx, username, project, name, &sealed, now)?;
            tx.commit().map_err(|error| error.to_string())?;
        }
        self.get_function_by_name(username, project, name)?
            .ok_or_else(|| "function was not stored".to_string())
    }

    /// Owner-scoped read by id, with the decrypted source.
    pub fn get_function(&self, id: &str, username: &str) -> Result<Option<StoredFunction>, String> {
        self.read_one(
            &format!(
                "SELECT {META_COLUMNS}, source FROM user_functions WHERE id=?1 AND username=?2"
            ),
            params![id, username],
        )
    }

    /// Owner-scoped read by `(project, name)`, with the decrypted source.
    pub fn get_function_by_name(
        &self,
        username: &str,
        project: &str,
        name: &str,
    ) -> Result<Option<StoredFunction>, String> {
        self.read_one(
            &format!(
                "SELECT {META_COLUMNS}, source FROM user_functions \
                 WHERE username=?1 AND project=?2 AND name=?3"
            ),
            params![username, project, name],
        )
    }

    fn read_one(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Option<StoredFunction>, String> {
        let conn = self.lock();
        let row: Option<(MetaRow, String)> = conn
            .query_row(sql, args, |row| {
                Ok((
                    (
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ),
                    row.get(8)?,
                ))
            })
            .optional()
            .map_err(|error| error.to_string())?;
        match row {
            Some((meta, sealed_source)) => {
                let mut item = meta_from(meta);
                item.source = Some(open(self.crypto(), &item.username, &sealed_source)?);
                Ok(Some(item))
            }
            None => Ok(None),
        }
    }

    /// Metadata only: sources are neither read nor decrypted here.
    pub fn list_functions(&self, username: &str) -> Result<Vec<StoredFunction>, String> {
        let conn: MutexGuard<'_, Connection> = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {META_COLUMNS} FROM user_functions WHERE username=?1 \
                 ORDER BY project, name"
            ))
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![username], meta_row)
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(rows.into_iter().map(meta_from).collect())
    }

    pub fn delete_function(&self, id: &str, username: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "DELETE FROM user_functions WHERE id=?1 AND username=?2",
                params![id, username],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }

    pub fn count_functions(&self, username: &str) -> Result<usize, String> {
        self.lock()
            .query_row(
                "SELECT COUNT(*) FROM user_functions WHERE username=?1",
                params![username],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count as usize)
            .map_err(|error| error.to_string())
    }

    pub fn note_function_call(&self, id: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "UPDATE user_functions SET call_count = call_count + 1, last_called_at=?1 WHERE id=?2",
                params![now_ms(), id],
            )
            .map_err(|error| error.to_string())?;
        Ok(changes == 1)
    }
}
