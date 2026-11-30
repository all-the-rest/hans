use crate::crypto::Crypto;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use ui_blocks::{Block, ToolCallRef};

/// Raw message row as stored: `(id, role, content, tool_calls, tool_call_id, name, created_at)`.
type MessageRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct Message {
    pub id: i64,
    pub role: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Typed widgets derived from the row (or stored verbatim for `role: "ui"`).
    /// Serialized into `GET /api/sessions/:id`; no new database column needed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocks: Option<Vec<Block>>,
    pub created_at: i64,
}

fn derive_blocks(
    role: &str,
    content: &str,
    calls: Option<&[ToolCall]>,
    tool_call_id: Option<&str>,
    name: Option<&str>,
) -> Option<Vec<Block>> {
    let references: Vec<ToolCallRef<'_>> = calls
        .into_iter()
        .flatten()
        .map(|call| ToolCallRef {
            id: &call.id,
            name: &call.name,
            arguments: &call.arguments,
        })
        .collect();
    let mut blocks = ui_blocks::blocks_for_message(role, content, &references, tool_call_id, name)?;
    ui_blocks::finalize_blocks(&mut blocks);
    Some(blocks)
}

#[derive(Clone, Debug, Serialize)]
pub struct Session {
    pub id: String,
    pub username: String,
    pub title: String,
    /// Agent id from `crate::agents`; the prompt and tool policy are derived
    /// from it, never stored per session.
    pub agent: String,
    /// Parent session for subagents; `None` for user-created sessions.
    #[serde(rename = "parentId", skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Row shape of the session columns shared by `list_sessions` and
/// `get_session`, before the encrypted title is opened.
type SessionRow = (String, String, String, String, Option<String>, i64, i64);

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub username: String,
    pub action: String,
    pub detail: String,
    pub ip: Option<String>,
    pub created_at: i64,
}

#[derive(Default)]
pub struct NewMessage<'a> {
    pub role: &'a str,
    pub content: &'a str,
    pub tool_calls: Option<&'a [ToolCall]>,
    pub tool_call_id: Option<&'a str>,
    pub name: Option<&'a str>,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut out = String::with_capacity(prefix.len() + 24);
    out.push_str(prefix);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One shared SQLite database for every user. Ownership is a column and every
/// query filters by username; there is no per-user database.
pub struct Store {
    conn: Mutex<Connection>,
    crypto: Crypto,
}

impl Store {
    /// Compatibility/test constructor: reads plaintext rows and writes
    /// plaintext. Production uses `open_with_crypto`.
    pub fn open(file: &Path) -> Result<Self, String> {
        Self::open_with_crypto(file, Crypto::disabled())
    }

    pub fn open_with_crypto(file: &Path, crypto: Crypto) -> Result<Self, String> {
        if let Some(parent) = file.parent() {
            // A new state directory is traversable (0711) but not listable, so
            // sandbox UIDs can reach their workspaces under it while the
            // database file itself stays 0600. An existing directory is left
            // as the operator set it.
            let existed = parent.exists();
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            #[cfg(unix)]
            if !existed {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o711));
            }
        }
        let conn = Connection::open(file)
            .map_err(|e| format!("cannot open database {}: {e}", file.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS sessions (
               id TEXT PRIMARY KEY,
               username TEXT NOT NULL,
               title TEXT NOT NULL DEFAULT '',
               agent TEXT NOT NULL DEFAULT 'general',
               parent_id TEXT,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(username, updated_at DESC);
             CREATE TABLE IF NOT EXISTS messages (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
               role TEXT NOT NULL,
               content TEXT NOT NULL DEFAULT '',
               tool_calls TEXT,
               tool_call_id TEXT,
               name TEXT,
               created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS messages_session_idx ON messages(session_id, id);
             CREATE TABLE IF NOT EXISTS sandbox_uids (
               username TEXT PRIMARY KEY,
               uid INTEGER NOT NULL UNIQUE,
               created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sandbox_bindings (
               username TEXT PRIMARY KEY,
               uid INTEGER NOT NULL UNIQUE,
               workspace_dev INTEGER NOT NULL,
               workspace_ino INTEGER NOT NULL,
               created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_log (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT NOT NULL,
               action TEXT NOT NULL,
               detail TEXT NOT NULL DEFAULT '',
               ip TEXT,
               created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS audit_log_id_idx ON audit_log(id DESC);
             CREATE INDEX IF NOT EXISTS audit_log_user_idx ON audit_log(username, id DESC);
             CREATE TRIGGER IF NOT EXISTS audit_log_no_update
               BEFORE UPDATE ON audit_log
               BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
             CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
               BEFORE DELETE ON audit_log
               BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        // v0.3.0 databases have no agent/parent columns. Add them in place so
        // existing sessions stay readable as `general`.
        for (column, ddl) in [
            (
                "agent",
                "ALTER TABLE sessions ADD COLUMN agent TEXT NOT NULL DEFAULT 'general'",
            ),
            (
                "parent_id",
                "ALTER TABLE sessions ADD COLUMN parent_id TEXT",
            ),
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name = ?1)",
                    params![column],
                    |row| row.get(0),
                )
                .map_err(|e| format!("cannot inspect sessions schema: {e}"))?;
            if !exists {
                conn.execute(ddl, [])
                    .map_err(|e| format!("cannot migrate sessions.{column}: {e}"))?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS sessions_parent_idx ON sessions(username, parent_id);",
        )
        .map_err(|e| format!("cannot index sessions.parent_id: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
            crypto,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn create_session(&self, username: &str, title: &str) -> Result<Session, String> {
        self.create_agent_session(username, title, crate::agents::default_agent().id, None)
    }

    /// Create a session bound to an agent and optionally to a parent session.
    /// The agent id is validated here so a database row can never point at an
    /// unknown policy.
    pub fn create_agent_session(
        &self,
        username: &str,
        title: &str,
        agent: &str,
        parent_id: Option<&str>,
    ) -> Result<Session, String> {
        let spec = crate::agents::find(agent).ok_or_else(|| format!("unknown agent: {agent}"))?;
        if let Some(parent) = parent_id {
            let belongs: bool = self
                .lock()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
                    params![parent, username],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            if !belongs {
                return Err("parent session not found".to_string());
            }
        }
        let id = random_id("ses_");
        let now = now_ms();
        let title: String = title.chars().take(200).collect();
        let sealed = self.crypto.encrypt(username, &title)?;
        self.lock()
            .execute(
                "INSERT INTO sessions (id, username, title, agent, parent_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![id, username, sealed, spec.id, parent_id, now],
            )
            .map_err(|e| e.to_string())?;
        self.get_session(&id, username)?
            .ok_or_else(|| "session not found after insert".to_string())
    }

    pub fn list_sessions(&self, username: &str) -> Result<Vec<Session>, String> {
        let raw: Vec<SessionRow> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare("SELECT id, username, title, agent, parent_id, created_at, updated_at FROM sessions WHERE username = ?1 ORDER BY updated_at DESC")
                .map_err(|e| e.to_string())?;
            let rows = statement
                .query_map(params![username], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?
        };
        raw.into_iter()
            .map(
                |(id, owner, title, agent, parent_id, created_at, updated_at)| {
                    Ok(Session {
                        id,
                        username: owner,
                        title: self.crypto.decrypt(username, &title)?,
                        agent,
                        parent_id,
                        created_at,
                        updated_at,
                    })
                },
            )
            .collect()
    }

    /// Sessions created by `parent_id`, oldest first. Used by the UI to show
    /// the subagent tree of a conversation.
    pub fn child_sessions(&self, parent_id: &str, username: &str) -> Result<Vec<Session>, String> {
        self.list_sessions(username).map(|sessions| {
            sessions
                .into_iter()
                .filter(|session| session.parent_id.as_deref() == Some(parent_id))
                .collect()
        })
    }

    pub fn get_session(&self, id: &str, username: &str) -> Result<Option<Session>, String> {
        let raw: Option<SessionRow> = self
            .lock()
            .query_row(
                "SELECT id, username, title, agent, parent_id, created_at, updated_at FROM sessions WHERE id = ?1 AND username = ?2",
                params![id, username],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match raw {
            Some((id, owner, title, agent, parent_id, created_at, updated_at)) => {
                Ok(Some(Session {
                    id,
                    username: owner,
                    title: self.crypto.decrypt(username, &title)?,
                    agent,
                    parent_id,
                    created_at,
                    updated_at,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn rename_session(&self, id: &str, username: &str, title: &str) -> Result<(), String> {
        let title: String = title.chars().take(200).collect();
        let sealed = self.crypto.encrypt(username, &title)?;
        self.lock()
            .execute(
                "UPDATE sessions SET title = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![sealed, now_ms(), id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Delete a session and every subagent session below it. Child sessions
    /// exist only on behalf of their parent, so leaving them behind would
    /// orphan work the user never started directly.
    pub fn delete_session(&self, id: &str, username: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "WITH RECURSIVE tree(id) AS (
                   SELECT id FROM sessions WHERE id = ?1 AND username = ?2
                   UNION ALL
                   SELECT child.id FROM sessions child JOIN tree ON child.parent_id = tree.id
                    WHERE child.username = ?2
                 )
                 DELETE FROM sessions WHERE id IN (SELECT id FROM tree) AND username = ?2",
                params![id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    pub fn add_message(
        &self,
        session_id: &str,
        username: &str,
        message: NewMessage<'_>,
    ) -> Result<Message, String> {
        let now = now_ms();
        let NewMessage {
            role,
            content,
            tool_calls,
            tool_call_id,
            name,
        } = message;
        let blocks = derive_blocks(role, content, tool_calls, tool_call_id, name);
        let content = self.crypto.encrypt(username, content)?;
        let calls_text = match tool_calls {
            Some(calls) => Some(self.crypto.encrypt(
                username,
                &serde_json::to_string(calls).map_err(|e| e.to_string())?,
            )?),
            None => None,
        };
        let conn = self.lock();
        let changes = conn
            .execute(
                "INSERT INTO messages (session_id, role, content, tool_calls, tool_call_id, name, created_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
                 WHERE EXISTS (SELECT 1 FROM sessions WHERE id = ?1 AND username = ?8)",
                params![
                    session_id,
                    role,
                    content,
                    calls_text,
                    tool_call_id,
                    name,
                    now,
                    username
                ],
            )
            .map_err(|e| e.to_string())?;
        if changes == 0 {
            return Err("session not found".to_string());
        }
        let id = conn.last_insert_rowid();
        conn.execute(
            "UPDATE sessions SET updated_at = ?1 WHERE id = ?2 AND username = ?3",
            params![now, session_id, username],
        )
        .map_err(|e| e.to_string())?;
        Ok(Message {
            id,
            role: role.to_string(),
            content: self.crypto.decrypt(username, &content)?,
            tool_calls: tool_calls.map(<[ToolCall]>::to_vec),
            tool_call_id: tool_call_id.map(str::to_string),
            name: name.map(str::to_string),
            blocks,
            created_at: now,
        })
    }

    fn messages(
        &self,
        session_id: &str,
        username: &str,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT * FROM (
                   SELECT m.id, m.role, m.content, m.tool_calls, m.tool_call_id, m.name, m.created_at
                   FROM messages m JOIN sessions s ON s.id = m.session_id
                   WHERE m.session_id = ?1 AND s.username = ?2
                   ORDER BY m.id DESC LIMIT ?3
                 ) ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let raw: Vec<MessageRow> = statement
            .query_map(params![session_id, username, limit], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(statement);
        drop(conn);
        let mut messages = Vec::with_capacity(raw.len());
        for (id, role, content, calls, tool_call_id, name, created_at) in raw {
            let content = self.crypto.decrypt(username, &content)?;
            let calls = match calls {
                Some(text) => {
                    let text = self.crypto.decrypt(username, &text)?;
                    serde_json::from_str::<Vec<ToolCall>>(&text).ok()
                }
                None => None,
            };
            let blocks = derive_blocks(
                &role,
                &content,
                calls.as_deref(),
                tool_call_id.as_deref(),
                name.as_deref(),
            );
            messages.push(Message {
                id,
                role,
                content,
                tool_calls: calls,
                tool_call_id,
                name,
                blocks,
                created_at,
            });
        }
        Ok(messages)
    }

    pub fn list_messages(
        &self,
        session_id: &str,
        username: &str,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        self.messages(session_id, username, limit)
    }

    pub fn recent_messages(
        &self,
        session_id: &str,
        username: &str,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        self.messages(session_id, username, limit)
    }

    /// Stable per-user UID for the sandbox, persisted so restarts never change
    /// ownership. The unique constraint prevents two users sharing a UID.
    pub fn allocate_uid(&self, username: &str, base: u32) -> Result<u32, String> {
        let mut conn = self.lock();
        let existing: Option<i64> = conn
            .query_row(
                "SELECT uid FROM sandbox_uids WHERE username = ?1",
                params![username],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(uid) = existing {
            return Ok(uid as u32);
        }
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let max: Option<i64> = transaction
            .query_row("SELECT MAX(uid) FROM sandbox_uids", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let uid = std::cmp::max(
            base as i64,
            max.map(|value| value + 1).unwrap_or(base as i64),
        );
        transaction
            .execute(
                "INSERT INTO sandbox_uids (username, uid, created_at) VALUES (?1, ?2, ?3)",
                params![username, uid, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        transaction.commit().map_err(|e| e.to_string())?;
        Ok(uid as u32)
    }

    /// Append an audit record. The detail must never contain message content;
    /// callers pass ids, tool names and outcomes.
    pub fn audit(
        &self,
        username: &str,
        action: &str,
        detail: &str,
        ip: Option<&str>,
    ) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT INTO audit_log (username, action, detail, ip, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    username.chars().take(64).collect::<String>(),
                    action.chars().take(64).collect::<String>(),
                    detail.chars().take(1000).collect::<String>(),
                    ip,
                    now_ms()
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn audit_best_effort(&self, username: &str, action: &str, detail: &str, ip: Option<&str>) {
        if let Err(error) = self.audit(username, action, detail, ip) {
            eprintln!("hans: cannot write audit record: {error}");
        }
    }

    pub fn list_audit(&self, limit: u32) -> Result<Vec<AuditEntry>, String> {
        let limit = limit.clamp(1, 1000);
        let conn = self.lock();
        let mut statement = conn
            .prepare("SELECT id, username, action, detail, ip, created_at FROM audit_log ORDER BY id DESC LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![limit], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    action: row.get(2)?,
                    detail: row.get(3)?,
                    ip: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    /// Verify that a username/UID pair still owns the same workspace inode.
    /// The first call records the binding; later calls refuse a changed UID or
    /// a replaced workspace instead of silently re-chowning another user's
    /// files into this account.
    pub fn check_workspace_binding(
        &self,
        username: &str,
        uid: u32,
        workspace_dev: u64,
        workspace_ino: u64,
    ) -> Result<(), String> {
        let conn = self.lock();
        let existing: Option<(i64, i64, i64)> = conn
            .query_row(
                "SELECT uid, workspace_dev, workspace_ino FROM sandbox_bindings WHERE username = ?1",
                params![username],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match existing {
            Some((bound_uid, dev, ino)) => {
                if bound_uid as u32 != uid {
                    return Err(format!(
                        "sandbox UID for {username} changed from {bound_uid} to {uid}; refusing to reuse the workspace (restore the database and data directory together, or run `hans sandbox rebind {username}` after checking ownership)"
                    ));
                }
                if dev as u64 != workspace_dev || ino as u64 != workspace_ino {
                    return Err(format!(
                        "workspace for {username} was replaced or moved; refusing to continue (verify the directory, then run `hans sandbox rebind {username}`)"
                    ));
                }
                Ok(())
            }
            None => {
                conn.execute(
                    "INSERT INTO sandbox_bindings (username, uid, workspace_dev, workspace_ino, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![username, uid, workspace_dev as i64, workspace_ino as i64, now_ms()],
                )
                .map_err(|e| {
                    if e.to_string().contains("UNIQUE") {
                        format!(
                            "sandbox UID {uid} is already bound to another user; refusing to share it with {username}"
                        )
                    } else {
                        e.to_string()
                    }
                })?;
                Ok(())
            }
        }
    }

    pub fn workspace_binding(&self, username: &str) -> Result<Option<(u32, u64, u64)>, String> {
        let conn = self.lock();
        let row: Option<(i64, i64, i64)> = conn
            .query_row(
                "SELECT uid, workspace_dev, workspace_ino FROM sandbox_bindings WHERE username = ?1",
                params![username],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(row.map(|(uid, dev, ino)| (uid as u32, dev as u64, ino as u64)))
    }

    pub fn clear_binding(&self, username: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "DELETE FROM sandbox_bindings WHERE username = ?1",
                params![username],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    /// Re-encrypt every session title and message with a new key. Runs in one
    /// immediate transaction: either every row is migrated or none is.
    pub fn rekey(&self, old: &Crypto, new: &Crypto) -> Result<(u64, u64), String> {
        let mut conn = self.lock();
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let sessions: Vec<(String, String, String)> = {
            let mut statement = transaction
                .prepare("SELECT id, username, title FROM sessions")
                .map_err(|e| e.to_string())?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            rows
        };
        for (id, username, title) in &sessions {
            let plaintext = old.decrypt(username, title)?;
            let sealed = new.encrypt(username, &plaintext)?;
            transaction
                .execute(
                    "UPDATE sessions SET title = ?1 WHERE id = ?2",
                    params![sealed, id],
                )
                .map_err(|e| e.to_string())?;
        }
        let messages: Vec<(i64, String, String, Option<String>)> = {
            let mut statement = transaction
                .prepare(
                    "SELECT m.id, s.username, m.content, m.tool_calls
                     FROM messages m JOIN sessions s ON s.id = m.session_id",
                )
                .map_err(|e| e.to_string())?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            rows
        };
        for (id, username, content, calls) in &messages {
            let content = new.encrypt(username, &old.decrypt(username, content)?)?;
            let calls = match calls {
                Some(text) => Some(new.encrypt(username, &old.decrypt(username, text)?)?),
                None => None,
            };
            transaction
                .execute(
                    "UPDATE messages SET content = ?1, tool_calls = ?2 WHERE id = ?3",
                    params![content, calls, id],
                )
                .map_err(|e| e.to_string())?;
        }
        transaction.commit().map_err(|e| e.to_string())?;
        Ok((sessions.len() as u64, messages.len() as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("t")));
        Store::open(&path).unwrap()
    }

    #[test]
    fn sessions_and_messages_are_owner_scoped() {
        let store = store();
        let alice = store.create_session("alice", "hello").unwrap();
        assert!(store.get_session(&alice.id, "bob").unwrap().is_none());
        assert!(store
            .add_message(
                &alice.id,
                "bob",
                NewMessage {
                    role: "user",
                    content: "stolen",
                    ..Default::default()
                }
            )
            .is_err());
        assert!(store
            .list_messages(&alice.id, "bob", 100)
            .unwrap()
            .is_empty());
        let message = store
            .add_message(
                &alice.id,
                "alice",
                NewMessage {
                    role: "user",
                    content: "hi",
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(message.role, "user");
        assert_eq!(
            store.list_messages(&alice.id, "alice", 100).unwrap().len(),
            1
        );
        assert!(!store.delete_session(&alice.id, "bob").unwrap());
        assert!(store.delete_session(&alice.id, "alice").unwrap());
    }

    #[test]
    fn messages_carry_typed_blocks() {
        let store = store();
        let session = store.create_session("alice", "widgets").unwrap();
        let call = ToolCall {
            id: "c1".into(),
            name: "read_file".into(),
            arguments: serde_json::json!({"path": "a.rs"}),
        };
        let assistant = store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "assistant",
                    content: "see [docs](https://example.test)",
                    tool_calls: Some(std::slice::from_ref(&call)),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(assistant.blocks.as_ref().unwrap().len(), 2);
        store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "tool",
                    content: "file body",
                    tool_call_id: Some("c1"),
                    name: Some("read_file"),
                    ..Default::default()
                },
            )
            .unwrap();
        let ui = r#"[{"kind":"actions","id":"a1","prompt":"Next?","options":[{"id":"go","label":"Go","value":"go"}]}]"#;
        store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "ui",
                    content: ui,
                    ..Default::default()
                },
            )
            .unwrap();
        let messages = store.list_messages(&session.id, "alice", 100).unwrap();
        assert!(matches!(
            messages[1].blocks.as_ref().unwrap()[0],
            Block::Tool {
                status: ui_blocks::Status::Done,
                ..
            }
        ));
        assert!(matches!(
            messages[2].blocks.as_ref().unwrap()[0],
            Block::Actions { .. }
        ));
        let json = serde_json::to_value(&messages[2]).unwrap();
        assert_eq!(json["blocks"][0]["kind"], "actions");
    }

    fn encrypted_store() -> (Store, std::path::PathBuf, Crypto) {
        let path = std::env::temp_dir().join(format!("hans-db-enc-{}.sqlite", random_id("t")));
        let crypto = Crypto::new([7u8; 32]);
        let store = Store::open_with_crypto(&path, crypto.clone()).unwrap();
        (store, path, crypto)
    }

    #[test]
    fn content_is_encrypted_at_rest_and_bound_to_the_owner() {
        let (store, path, crypto) = encrypted_store();
        let session = store.create_session("alice", "Top secret title").unwrap();
        store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "user",
                    content: "very secret message body",
                    ..Default::default()
                },
            )
            .unwrap();

        let raw = Connection::open(&path).unwrap();
        let title: String = raw
            .query_row(
                "SELECT title FROM sessions WHERE id = ?1",
                params![session.id],
                |row| row.get(0),
            )
            .unwrap();
        let content: String = raw
            .query_row(
                "SELECT content FROM messages WHERE session_id = ?1",
                params![session.id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(title.starts_with(crate::crypto::PREFIX));
        assert!(content.starts_with(crate::crypto::PREFIX));
        assert!(!title.contains("Top secret"));
        assert!(!content.contains("very secret"));

        assert_eq!(
            store
                .get_session(&session.id, "alice")
                .unwrap()
                .unwrap()
                .title,
            "Top secret title"
        );
        assert_eq!(
            store.list_messages(&session.id, "alice", 10).unwrap()[0].content,
            "very secret message body"
        );

        // A different master key cannot read the row.
        assert!(Store::open_with_crypto(&path, Crypto::new([8u8; 32]))
            .unwrap()
            .get_session(&session.id, "alice")
            .is_err());

        // A row copied to another user cannot be decrypted with that user's key.
        raw.execute(
            "UPDATE sessions SET username = 'bob' WHERE id = ?1",
            params![session.id],
        )
        .unwrap();
        assert!(store.get_session(&session.id, "bob").is_err());
        assert!(store.get_session(&session.id, "alice").unwrap().is_none());

        drop(raw);
        let _ = crypto;
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rekey_migrates_every_row_in_one_transaction() {
        let (store, path, _) = encrypted_store();
        let session = store.create_session("alice", "title").unwrap();
        store
            .add_message(
                &session.id,
                "alice",
                NewMessage {
                    role: "assistant",
                    content: "answer",
                    ..Default::default()
                },
            )
            .unwrap();
        let new = Crypto::new([9u8; 32]);
        assert!(store.rekey(&Crypto::disabled(), &new).is_err());
        // The wrong old key fails before changing anything.
        assert_eq!(
            store.list_messages(&session.id, "alice", 10).unwrap()[0].content,
            "answer"
        );

        let old = Crypto::new([7u8; 32]);
        assert_eq!(store.rekey(&old, &new).unwrap(), (1, 1));
        assert!(store.get_session(&session.id, "alice").is_err());
        let with_new = Store::open_with_crypto(&path, new).unwrap();
        assert_eq!(
            with_new
                .get_session(&session.id, "alice")
                .unwrap()
                .unwrap()
                .title,
            "title"
        );
        assert_eq!(
            with_new.list_messages(&session.id, "alice", 10).unwrap()[0].content,
            "answer"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_entries_are_ordered_and_admin_readable() {
        let path = std::env::temp_dir().join(format!("hans-db-audit-{}.sqlite", random_id("t")));
        let store = Store::open(&path).unwrap();
        store
            .audit("alice", "login", "password", Some("127.0.0.1"))
            .unwrap();
        store
            .audit("bob", "tool", "shell ok=true 3ms", None)
            .unwrap();
        let entries = store.list_audit(10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "tool");
        assert_eq!(entries[0].ip, None);
        assert_eq!(entries[1].username, "alice");
        assert_eq!(entries[1].ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(store.list_audit(1).unwrap().len(), 1);

        // The audit log is append-only at the database level, not just by
        // application convention.
        let raw = rusqlite::Connection::open(&path).unwrap();
        assert!(raw
            .execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1", [])
            .is_err());
        assert!(raw
            .execute("DELETE FROM audit_log WHERE id = 1", [])
            .is_err());
        assert_eq!(store.list_audit(10).unwrap().len(), 2);
    }

    #[test]
    fn workspace_bindings_reject_uid_and_inode_changes() {
        let store = store();
        store
            .check_workspace_binding("alice", 20000, 10, 20)
            .unwrap();
        store
            .check_workspace_binding("alice", 20000, 10, 20)
            .unwrap();
        assert!(store
            .check_workspace_binding("alice", 20001, 10, 20)
            .is_err());
        assert!(store
            .check_workspace_binding("alice", 20000, 10, 21)
            .is_err());
        // A UID cannot be shared with a second username.
        assert!(store.check_workspace_binding("bob", 20000, 10, 20).is_err());
        store.check_workspace_binding("bob", 20001, 10, 20).unwrap();
        assert_eq!(
            store.workspace_binding("alice").unwrap(),
            Some((20000, 10, 20))
        );
        store.clear_binding("alice").unwrap();
        assert_eq!(store.workspace_binding("alice").unwrap(), None);
    }

    #[test]
    fn uids_are_stable_and_unique() {
        let store = store();
        let alice = store.allocate_uid("alice", 20000).unwrap();
        let bob = store.allocate_uid("bob", 20000).unwrap();
        assert_eq!(alice, 20000);
        assert_eq!(bob, 20001);
        assert_eq!(store.allocate_uid("alice", 20000).unwrap(), alice);
    }

    #[test]
    fn sessions_carry_agent_and_parent() {
        let store = store();
        let parent = store.create_session("alice", "root").unwrap();
        assert_eq!(parent.agent, "general");
        assert_eq!(parent.parent_id, None);

        let child = store
            .create_agent_session("alice", "search", "build", Some(&parent.id))
            .unwrap();
        assert_eq!(child.agent, "build");
        assert_eq!(child.parent_id.as_deref(), Some(parent.id.as_str()));

        let listed = store.list_sessions("alice").unwrap();
        let child_row = listed.iter().find(|row| row.id == child.id).unwrap();
        assert_eq!(child_row.agent, "build");
        assert_eq!(child_row.parent_id.as_deref(), Some(parent.id.as_str()));

        let children = store.child_sessions(&parent.id, "alice").unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].id, child.id);
        assert!(store.child_sessions(&parent.id, "bob").unwrap().is_empty());

        assert!(store
            .create_agent_session("alice", "nope", "root", None)
            .is_err());
        assert!(store
            .create_agent_session("alice", "nope", "general", Some("ses_missing"))
            .is_err());
        assert!(store
            .create_agent_session("bob", "nope", "general", Some(&parent.id))
            .is_err());
    }

    #[test]
    fn deleting_a_parent_removes_its_subagents() {
        let store = store();
        let parent = store.create_session("alice", "root").unwrap();
        let child = store
            .create_agent_session("alice", "child", "general", Some(&parent.id))
            .unwrap();
        let grandchild = store
            .create_agent_session("alice", "grandchild", "plan", Some(&child.id))
            .unwrap();
        store
            .add_message(
                &child.id,
                "alice",
                NewMessage {
                    role: "user",
                    content: "hello",
                    ..Default::default()
                },
            )
            .unwrap();

        assert!(store.delete_session(&parent.id, "alice").unwrap());
        assert!(store.get_session(&parent.id, "alice").unwrap().is_none());
        assert!(store.get_session(&child.id, "alice").unwrap().is_none());
        assert!(store
            .get_session(&grandchild.id, "alice")
            .unwrap()
            .is_none());
        assert!(store
            .list_messages(&child.id, "alice", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn v03_sessions_are_migrated_to_general() {
        let path = std::env::temp_dir().join(format!("hans-db-{}.sqlite", random_id("t")));
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sessions (
                   id TEXT PRIMARY KEY,
                   username TEXT NOT NULL,
                   title TEXT NOT NULL DEFAULT '',
                   created_at INTEGER NOT NULL,
                   updated_at INTEGER NOT NULL
                 );
                 INSERT INTO sessions VALUES ('ses_legacy', 'alice', 'old', 1, 1);",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let session = store.get_session("ses_legacy", "alice").unwrap().unwrap();
        assert_eq!(session.agent, "general");
        assert_eq!(session.parent_id, None);
        let _ = std::fs::remove_file(&path);
    }
}
