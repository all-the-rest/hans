use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;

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
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Session {
    pub id: String,
    pub username: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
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
}

impl Store {
    pub fn open(file: &Path) -> Result<Self, String> {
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
             );",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn create_session(&self, username: &str, title: &str) -> Result<Session, String> {
        let id = random_id("ses_");
        let now = now_ms();
        let title: String = title.chars().take(200).collect();
        self.lock()
            .execute(
                "INSERT INTO sessions (id, username, title, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
                params![id, username, title, now],
            )
            .map_err(|e| e.to_string())?;
        self.get_session(&id, username)?
            .ok_or_else(|| "session not found after insert".to_string())
    }

    pub fn list_sessions(&self, username: &str) -> Result<Vec<Session>, String> {
        let conn = self.lock();
        let mut statement = conn
            .prepare("SELECT id, username, title, created_at, updated_at FROM sessions WHERE username = ?1 ORDER BY updated_at DESC")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![username], |row| {
                Ok(Session {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    title: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn get_session(&self, id: &str, username: &str) -> Result<Option<Session>, String> {
        self.lock()
            .query_row(
                "SELECT id, username, title, created_at, updated_at FROM sessions WHERE id = ?1 AND username = ?2",
                params![id, username],
                |row| {
                    Ok(Session {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        title: row.get(2)?,
                        created_at: row.get(3)?,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn rename_session(&self, id: &str, username: &str, title: &str) -> Result<(), String> {
        let title: String = title.chars().take(200).collect();
        self.lock()
            .execute(
                "UPDATE sessions SET title = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![title, now_ms(), id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_session(&self, id: &str, username: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "DELETE FROM sessions WHERE id = ?1 AND username = ?2",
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
        let calls_text = match tool_calls {
            Some(calls) => Some(serde_json::to_string(calls).map_err(|e| e.to_string())?),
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
            content: content.to_string(),
            tool_calls: tool_calls.map(<[ToolCall]>::to_vec),
            tool_call_id: tool_call_id.map(str::to_string),
            name: name.map(str::to_string),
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
        let rows = statement
            .query_map(params![session_id, username, limit], |row| {
                let calls: Option<String> = row.get(3)?;
                Ok(Message {
                    id: row.get(0)?,
                    role: row.get(1)?,
                    content: row.get(2)?,
                    tool_calls: calls
                        .as_deref()
                        .and_then(|text| serde_json::from_str::<Vec<ToolCall>>(text).ok()),
                    tool_call_id: row.get(4)?,
                    name: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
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
    fn uids_are_stable_and_unique() {
        let store = store();
        let alice = store.allocate_uid("alice", 20000).unwrap();
        let bob = store.allocate_uid("bob", 20000).unwrap();
        assert_eq!(alice, 20000);
        assert_eq!(bob, 20001);
        assert_eq!(store.allocate_uid("alice", 20000).unwrap(), alice);
    }
}
