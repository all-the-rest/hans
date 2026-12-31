#[path = "db_readable_messages.rs"]
mod readable_messages;
use crate::crypto::Crypto;
pub(crate) use readable_messages::{TranscriptPageError, TranscriptPageRequest};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use ui_blocks::{Block, ToolCallRef};

/// Raw message row as stored: `(id, role, content, tool_calls, tool_call_id, name, metadata, created_at, model, usage, tool_ok)`.
type MessageRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
);

/// Row shape used by key rotation: id, owner, content, tool calls, metadata, usage.
type RekeyMessageRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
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
    /// Persisted tool-call success flag (#74), serialized as `ok` like
    /// the transient SSE `tool_result` event. `None` for non-tool rows
    /// and rows written before the column existed.
    #[serde(rename = "ok", skip_serializing_if = "Option::is_none")]
    pub tool_ok: Option<bool>,
    /// Encrypted-at-rest JSON Attributes attached by automations. Kept as a
    /// nullable column so ordinary chat rows stay unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Typed widgets derived from the row (or stored verbatim for `role: "ui"`).
    /// Serialized into `GET /api/sessions/:id`; no new database column needed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocks: Option<Vec<Block>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Sealed JSON token usage for assistant rows; decrypted for the owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Value>,
    pub created_at: i64,
}

pub(crate) fn derive_blocks(
    role: &str,
    content: &str,
    calls: Option<&[ToolCall]>,
    tool_call_id: Option<&str>,
    name: Option<&str>,
) -> Option<Vec<Block>> {
    // Commands and goal notes are rendered by role in the UI, not as text blocks.
    if role == "command" || role == "note" {
        return None;
    }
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

#[derive(Clone, Serialize)]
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
    /// Readable by every authenticated configured user when the operator has
    /// enabled `sharing.allowPublic`.
    #[serde(rename = "sharedPublic")]
    pub shared_public: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub pinned: bool,
    pub archived: bool,
    /// Per-session MCP server selection (#78): `Some` narrows this
    /// session to exactly these servers (already intersected with
    /// agent/role policy at creation); `None` = legacy behaviour
    /// (agent allowlist + role permission only).
    #[serde(rename = "mcpServers", skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<String>>,
    /// Owner-provided system prompt (#108), sealed at rest like the title;
    /// `None` = no prompt. Instruction layer only, never a tool grant. Its
    /// `Debug` is manual in `session_store.rs` (kept out of this file to keep
    /// db.rs headroom): keep prompt text out of logs.
    #[serde(rename = "systemPrompt", skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    pub paused: bool,
    #[serde(rename = "pausedAt")]
    pub paused_at: Option<i64>,
    #[serde(rename = "forkOf", skip_serializing_if = "Option::is_none")]
    pub fork_of: Option<String>,
    #[serde(
        rename = "forkBeforeMessageId",
        skip_serializing_if = "Option::is_none"
    )]
    pub fork_before_message_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Row shape of the session columns shared by every session query, before the
/// encrypted title is opened. Titles are decrypted with the OWNER name, never
/// with the viewer's: the ciphertext is bound to the owner as AEAD associated
/// data (`src/crypto.rs`).
type SessionRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
    i64,
    Option<String>,
    i64,
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

/// Owner OR public OR explicit grant. A granted/public ancestor also exposes
/// its subagent sessions: they are part of the same conversation. `public` and
/// `grants` are separate runtime switches, so disabling sharing makes stored
/// rows inert without deleting them.
const READABLE_SQL: &str = "WITH RECURSIVE visible(id) AS (
    SELECT s.id FROM sessions s
     WHERE s.username = ?1 OR (?2 = 1 AND s.shared_public = 1)
        OR (?3 = 1 AND EXISTS (SELECT 1 FROM session_shares sh
                              WHERE sh.session_id = s.id AND sh.username = ?1))
    UNION
    SELECT c.id FROM sessions c JOIN visible v ON c.parent_id = v.id
  )";

#[rustfmt::skip]
fn session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?, row.get(9)?, row.get(10)?, row.get(11)?, row.get(12)?, row.get(13)?, row.get(14)?, row.get(15)?))
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub username: String,
    pub action: String,
    pub detail: String,
    pub ip: Option<String>,
    pub created_at: i64,
}

/// Internal encrypted tool-result metadata linking to the declaring assistant row.
pub(crate) const TOOL_BATCH_ID_METADATA: &str = "hansToolBatchId";

#[derive(Default)]
pub struct NewMessage<'a> {
    pub role: &'a str,
    pub content: &'a str,
    pub tool_calls: Option<&'a [ToolCall]>,
    pub tool_call_id: Option<&'a str>,
    pub name: Option<&'a str>,
    pub tool_ok: Option<bool>,
    pub metadata: Option<&'a Value>,
    pub model: Option<&'a str>,
    pub usage: Option<&'a Value>,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn random_id(prefix: &str) -> String {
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

fn session_tree_ids_on(conn: &Connection, id: &str, username: &str) -> Result<Vec<String>, String> {
    let mut statement = conn
        .prepare(
            "WITH RECURSIVE tree(id) AS (
               SELECT id FROM sessions WHERE id = ?1 AND username = ?2
               UNION ALL
               SELECT child.id FROM sessions child JOIN tree ON child.parent_id = tree.id
                WHERE child.username = ?2
             )
             SELECT id FROM tree ORDER BY id",
        )
        .map_err(|e| e.to_string())?;
    let rows = statement
        .query_map(params![id, username], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

impl Store {
    /// Compatibility/test constructor: reads plaintext rows and writes
    /// plaintext. Production uses `open_with_crypto`.
    pub fn open(file: &Path) -> Result<Self, String> {
        Self::open_with_crypto(file, Crypto::disabled())
    }

    pub fn open_with_crypto(file: &Path, crypto: Crypto) -> Result<Self, String> {
        Self::open_with_options(file, crypto, true)
    }

    /// Offline maintenance open for `hans prune` (#76): runs the same schema
    /// migrations but never sweeps `assistant_draft` rows. A draft can belong
    /// to a live turn of a running server, and the offline path must not
    /// delete drafts at all (they are only swept by the in-server tick).
    pub fn open_for_prune(file: &Path, crypto: Crypto) -> Result<Self, String> {
        Self::open_with_options(file, crypto, false)
    }

    /// Read-only open for `hans prune --dry-run` (#76): never creates or
    /// migrates the schema and never writes. The caller must exist-check the
    /// file and handle missing newer columns via `table_has_column`.
    pub fn open_read_only(file: &Path, crypto: Crypto) -> Result<Self, String> {
        let conn = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("cannot open database {}: {e}", file.display()))?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")
            .map_err(|e| format!("cannot configure database {}: {e}", file.display()))?;
        Ok(Self {
            conn: Mutex::new(conn),
            crypto,
        })
    }

    fn open_with_options(file: &Path, crypto: Crypto, sweep_drafts: bool) -> Result<Self, String> {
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
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS sessions (
               id TEXT PRIMARY KEY,
               username TEXT NOT NULL,
               title TEXT NOT NULL DEFAULT '',
               agent TEXT NOT NULL DEFAULT 'general',
               parent_id TEXT,
               shared_public INTEGER NOT NULL DEFAULT 0,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               archived_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(username, updated_at DESC);
             CREATE TABLE IF NOT EXISTS session_shares (
               session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
               username TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               PRIMARY KEY (session_id, username)
             );
             CREATE INDEX IF NOT EXISTS session_shares_user_idx ON session_shares(username, session_id);
             CREATE TABLE IF NOT EXISTS messages (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
               role TEXT NOT NULL,
               content TEXT NOT NULL DEFAULT '',
               tool_calls TEXT,
               tool_call_id TEXT,
               name TEXT,
               metadata TEXT,
               tool_ok INTEGER,
               created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS messages_session_idx ON messages(session_id, id);
             CREATE INDEX IF NOT EXISTS messages_transcript_idx ON messages(session_id, id) WHERE role<>'assistant_draft';
             CREATE TABLE IF NOT EXISTS tool_recovery_checkpoints (
               session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
               upto_message_id INTEGER NOT NULL
             );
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
             CREATE TABLE IF NOT EXISTS sandbox_uid_tombstones (
               uid INTEGER PRIMARY KEY,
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
             -- Supports the per-resource proposal dedupe
             -- (action + detail + created_at, see mcp_proposal_audit).
             CREATE INDEX IF NOT EXISTS audit_log_action_detail_idx
               ON audit_log(action, detail, created_at);
             CREATE TRIGGER IF NOT EXISTS audit_log_no_update
               BEFORE UPDATE ON audit_log
               BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
             CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
               BEFORE DELETE ON audit_log
               BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        crate::plugin_state::ensure_schema(&conn)?;
        // One-time compatibility shim: a database from before #144 still has
        // the core `session_goals` table; move it into the generic store and
        // drop it. A corrupt row aborts the open (fail closed). Only an open
        // with a key may migrate: `hans doctor` and `hans sandbox rebind` open
        // with disabled crypto and must leave the old table untouched.
        if crypto.enabled() {
            crate::goals::migrate(&conn, &crypto)?;
        }
        crate::automation_store::ensure_schema(&conn)?;
        crate::automation_observability_store::ensure_schema(&conn)?;
        crate::mcp_event_store::ensure_schema(&conn)?;
        crate::function_store::ensure_schema(&conn)?;
        crate::compaction_store::ensure_schema(&conn)?;
        crate::instruction_state::ensure_schema(&conn)?;
        crate::queue_store::ensure_schema(&conn)?;
        crate::gate_store::ensure_schema(&conn)?;
        crate::policy_store::ensure_schema(&conn)?;
        crate::kv_store::ensure_schema(&conn)?;
        crate::mcp_policy_store::ensure_schema(&conn)?;
        crate::user_mcp_store::ensure_schema(&conn)?;
        crate::browser::artifacts::ensure_schema(&conn)?;
        crate::asset_store::ensure_schema(&conn)?;
        crate::capability_store::ensure_schema(&conn)?;
        crate::capability_defaults::ensure_schema(&conn)?;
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
            (
                "shared_public",
                "ALTER TABLE sessions ADD COLUMN shared_public INTEGER NOT NULL DEFAULT 0",
            ),
            ("model", "ALTER TABLE sessions ADD COLUMN model TEXT"),
            (
                "pinned",
                "ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "archived",
                "ALTER TABLE sessions ADD COLUMN archived INTEGER NOT NULL DEFAULT 0",
            ),
            ("fork_of", "ALTER TABLE sessions ADD COLUMN fork_of TEXT"),
            (
                "fork_before_message_id",
                "ALTER TABLE sessions ADD COLUMN fork_before_message_id INTEGER",
            ),
            (
                "paused_at",
                "ALTER TABLE sessions ADD COLUMN paused_at INTEGER",
            ),
            (
                "mcp_servers",
                "ALTER TABLE sessions ADD COLUMN mcp_servers TEXT",
            ),
            (
                "archived_at",
                "ALTER TABLE sessions ADD COLUMN archived_at INTEGER",
            ),
            (
                "system_prompt",
                "ALTER TABLE sessions ADD COLUMN system_prompt TEXT",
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
        // Automation prompts add a nullable metadata column to existing
        // messages; older rows remain readable without it.
        let metadata_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('messages') WHERE name = 'metadata')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("cannot inspect messages schema: {e}"))?;
        if !metadata_exists {
            conn.execute("ALTER TABLE messages ADD COLUMN metadata TEXT", [])
                .map_err(|e| format!("cannot migrate messages.metadata: {e}"))?;
        }
        for column in ["model", "usage"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('messages') WHERE name = ?1)",
                    params![column],
                    |row| row.get(0),
                )
                .map_err(|e| format!("cannot inspect messages schema: {e}"))?;
            if !exists {
                conn.execute(
                    &format!("ALTER TABLE messages ADD COLUMN {column} TEXT"),
                    [],
                )
                .map_err(|e| format!("cannot migrate messages.{column}: {e}"))?;
            }
        }
        {
            let tool_ok_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('messages') WHERE name = 'tool_ok')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| format!("cannot inspect messages schema: {e}"))?;
            if !tool_ok_exists {
                conn.execute("ALTER TABLE messages ADD COLUMN tool_ok INTEGER", [])
                    .map_err(|e| format!("cannot migrate messages.tool_ok: {e}"))?;
            }
        }
        // #76: existing archived sessions get their archive grace clock from
        // `updated_at`; archive/unarchive PATCH paths keep it current.
        conn.execute(
            "UPDATE sessions SET archived_at = updated_at
              WHERE archived != 0 AND archived_at IS NULL",
            [],
        )
        .map_err(|e| format!("cannot backfill sessions.archived_at: {e}"))?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS sessions_parent_idx ON sessions(username, parent_id);
             CREATE INDEX IF NOT EXISTS sessions_public_idx ON sessions(shared_public, updated_at DESC);",
        )
        .map_err(|e| format!("cannot index sessions.parent_id: {e}"))?;
        // Orphan streaming placeholders from a crashed turn never surface.
        // Offline prune (`open_for_prune`) must never delete drafts (#76).
        if sweep_drafts {
            conn.execute("DELETE FROM messages WHERE role = 'assistant_draft'", [])
                .map_err(|e| format!("cannot sweep draft messages: {e}"))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            crypto,
        })
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Crate-wide access to the connection for the store modules, so their
    /// SQL stays out of this ratcheted file.
    pub(crate) fn connection(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.lock()
    }

    pub(crate) fn crypto(&self) -> &Crypto {
        &self.crypto
    }

    fn session_from_row(&self, row: SessionRow) -> Result<Session, String> {
        let (
            id,
            owner,
            title,
            agent,
            parent_id,
            shared_public,
            created_at,
            updated_at,
            model,
            pinned,
            archived,
            fork_of,
            fork_before_message_id,
            paused_at,
            mcp_servers,
            system_prompt,
        ) = row;
        Ok(Session {
            id,
            username: owner.clone(),
            title: self.crypto.decrypt(&owner, &title)?,
            system_prompt: system_prompt
                .map(|text| self.crypto.decrypt(&owner, &text))
                .transpose()?,
            agent,
            parent_id,
            shared_public: shared_public != 0,
            model,
            pinned: pinned != 0,
            archived: archived != 0,
            paused: paused_at.is_some(),
            paused_at,
            // Unparseable stored selection fails closed to "no servers".
            mcp_servers: mcp_servers
                .as_deref()
                .map(|text| serde_json::from_str::<Vec<String>>(text).unwrap_or_default()),
            fork_of,
            fork_before_message_id,
            created_at,
            updated_at,
        })
    }

    fn owned(&self, id: &str, username: &str) -> Result<bool, String> {
        self.lock()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
                params![id, username],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())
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
        self.create_agent_session_model(username, title, agent, parent_id, None)
    }

    /// Owner-only list. Every legacy caller keeps this exact scope; the
    /// readable variant below is used only by the HTTP read paths.
    pub fn list_sessions(&self, username: &str) -> Result<Vec<Session>, String> {
        let raw: Vec<SessionRow> = {
            let conn = self.lock();
            let mut statement = conn
                .prepare("SELECT id, username, title, agent, parent_id, shared_public, created_at, updated_at, model, pinned, archived, fork_of, fork_before_message_id, paused_at, mcp_servers, system_prompt FROM sessions WHERE username = ?1 ORDER BY updated_at DESC")
                .map_err(|e| e.to_string())?;
            let rows = statement
                .query_map(params![username], session_row)
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?
        };
        raw.into_iter()
            .map(|row| self.session_from_row(row))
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
                "SELECT id, username, title, agent, parent_id, shared_public, created_at, updated_at, model, pinned, archived, fork_of, fork_before_message_id, paused_at, mcp_servers, system_prompt FROM sessions WHERE id = ?1 AND username = ?2",
                params![id, username],
                session_row,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        raw.map(|row| self.session_from_row(row)).transpose()
    }

    /// Readable-session detail: owner, explicitly granted user or public
    /// viewer. Each switch is passed in by the HTTP layer from `Config`, so a
    /// disabled feature cannot be bypassed by stale rows in the database.
    pub fn get_readable_session(
        &self,
        id: &str,
        viewer: &str,
        public_allowed: bool,
        grants_allowed: bool,
    ) -> Result<Option<Session>, String> {
        let sql = format!(
            "{READABLE_SQL} SELECT id, username, title, agent, parent_id, shared_public, created_at, updated_at, model, pinned, archived, fork_of, fork_before_message_id, paused_at, mcp_servers, system_prompt FROM sessions WHERE id = ?4 AND id IN (SELECT id FROM visible)"
        );
        let raw: Option<SessionRow> = self
            .lock()
            .query_row(
                &sql,
                params![viewer, public_allowed as i32, grants_allowed as i32, id],
                session_row,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        raw.map(|row| self.session_from_row(row)).transpose()
    }

    pub fn list_readable_sessions(
        &self,
        viewer: &str,
        public_allowed: bool,
        grants_allowed: bool,
    ) -> Result<Vec<Session>, String> {
        let sql = format!(
            "{READABLE_SQL} SELECT id, username, title, agent, parent_id, shared_public, created_at, updated_at, model, pinned, archived, fork_of, fork_before_message_id, paused_at, mcp_servers, system_prompt FROM sessions WHERE id IN (SELECT id FROM visible) ORDER BY updated_at DESC"
        );
        let raw: Vec<SessionRow> = {
            let conn = self.lock();
            let mut statement = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = statement
                .query_map(
                    params![viewer, public_allowed as i32, grants_allowed as i32],
                    session_row,
                )
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?
        };
        raw.into_iter()
            .map(|row| self.session_from_row(row))
            .collect()
    }

    /// Subagent sessions of a parent the viewer can already read.
    pub fn readable_child_sessions(
        &self,
        parent_id: &str,
        viewer: &str,
        public_allowed: bool,
        grants_allowed: bool,
    ) -> Result<Vec<Session>, String> {
        Ok(self
            .list_readable_sessions(viewer, public_allowed, grants_allowed)?
            .into_iter()
            .filter(|session| session.parent_id.as_deref() == Some(parent_id))
            .collect())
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

    /// Delete a session and every subagent session below it atomically,
    /// returning the exact deleted session IDs (including descendants that
    /// existed at commit time). Child sessions exist only on behalf of their
    /// parent, so leaving them behind would orphan work the user never started
    /// directly.
    pub fn delete_session_tree(&self, id: &str, username: &str) -> Result<Vec<String>, String> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let ids = session_tree_ids_on(&tx, id, username)?;
        if !ids.is_empty() {
            tx.execute(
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
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(ids)
    }

    /// Preview the exact session-tree IDs that `delete_session_tree` would
    /// delete for this owner (used to clean up browser profiles before the
    /// irreversible database delete).
    pub fn session_tree_ids(&self, id: &str, username: &str) -> Result<Vec<String>, String> {
        let conn = self.lock();
        session_tree_ids_on(&conn, id, username)
    }

    /// Delete the session tree only if its exact ID set still equals
    /// `expected` inside one IMMEDIATE transaction. Returns `None` when the
    /// tree changed (for example a new descendant appeared) and the caller
    /// must clean up the new tree and retry before any row is deleted.
    pub fn delete_session_tree_if_unchanged(
        &self,
        id: &str,
        username: &str,
        expected: &[String],
    ) -> Result<Option<Vec<String>>, String> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let ids = session_tree_ids_on(&tx, id, username)?;
        if ids != expected {
            return Ok(None);
        }
        if !ids.is_empty() {
            tx.execute(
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
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(ids))
    }

    /// Delete a session and every subagent session below it. Child sessions
    /// exist only on behalf of their parent, so leaving them behind would
    /// orphan work the user never started directly.
    pub fn delete_session(&self, id: &str, username: &str) -> Result<bool, String> {
        Ok(!self.delete_session_tree(id, username)?.is_empty())
    }

    /// Test seam for fixtures that need a session row with a fixed id.
    #[doc(hidden)]
    pub fn insert_test_session(&self, id: &str, username: &str) -> Result<(), String> {
        self.lock()
            .execute(
                "INSERT OR IGNORE INTO sessions (id, username, title, created_at, updated_at)
                 VALUES (?1, ?2, '', 1, 1)",
                params![id, username],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Test seam to model a `plan` agent session without a full turn.
    #[doc(hidden)]
    pub fn set_session_agent(&self, id: &str, agent: &str) -> Result<(), String> {
        self.lock()
            .execute(
                "UPDATE sessions SET agent=?1 WHERE id=?2",
                params![agent, id],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Owner-only share state, or `None` when the caller is not the owner.
    pub fn shares(&self, id: &str, owner: &str) -> Result<Option<(Vec<String>, bool)>, String> {
        if !self.owned(id, owner)? {
            return Ok(None);
        }
        let conn = self.lock();
        let public: i64 = conn
            .query_row(
                "SELECT shared_public FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        let mut statement = conn
            .prepare("SELECT username FROM session_shares WHERE session_id = ?1 ORDER BY username")
            .map_err(|e| e.to_string())?;
        let users = statement
            .query_map(params![id], |row| row.get(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        Ok(Some((users, public != 0)))
    }

    /// Every share mutation re-checks ownership; a readable non-owner can
    /// never grant, revoke or make a session public.
    pub fn grant_share(&self, id: &str, owner: &str, target: &str) -> Result<bool, String> {
        if !self.owned(id, owner)? {
            return Ok(false);
        }
        let changes = self
            .lock()
            .execute(
                "INSERT OR IGNORE INTO session_shares (session_id, username, created_at) VALUES (?1, ?2, ?3)",
                params![id, target, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    pub fn revoke_share(&self, id: &str, owner: &str, target: &str) -> Result<bool, String> {
        if !self.owned(id, owner)? {
            return Ok(false);
        }
        let changes = self
            .lock()
            .execute(
                "DELETE FROM session_shares WHERE session_id = ?1 AND username = ?2",
                params![id, target],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    pub fn set_shared_public(&self, id: &str, owner: &str, public: bool) -> Result<bool, String> {
        if !self.owned(id, owner)? {
            return Ok(false);
        }
        let changes = self
            .lock()
            .execute(
                "UPDATE sessions SET shared_public = ?1 WHERE id = ?2",
                params![public as i32, id],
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
            tool_ok,
            metadata,
            model,
            usage,
        } = message;
        let blocks = derive_blocks(role, content, tool_calls, tool_call_id, name);
        let content = self.crypto.encrypt(username, content)?;
        let metadata = match metadata {
            Some(value) => Some(self.crypto.encrypt(
                username,
                &serde_json::to_string(value).map_err(|e| e.to_string())?,
            )?),
            None => None,
        };
        let calls_text = match tool_calls {
            Some(calls) => Some(self.crypto.encrypt(
                username,
                &serde_json::to_string(calls).map_err(|e| e.to_string())?,
            )?),
            None => None,
        };
        let usage_text = match usage {
            Some(value) => Some(self.crypto.encrypt(
                username,
                &serde_json::to_string(value).map_err(|e| e.to_string())?,
            )?),
            None => None,
        };
        let conn = self.lock();
        let changes = conn
            .execute(
                "INSERT INTO messages (session_id, role, content, tool_calls, tool_call_id, name, metadata, created_at, model, usage, tool_ok)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?10, ?11, ?12
                 WHERE EXISTS (SELECT 1 FROM sessions WHERE id = ?1 AND username = ?9)",
                params![
                    session_id,
                    role,
                    content,
                    calls_text,
                    tool_call_id,
                    name,
                    metadata,
                    now,
                    username,
                    model,
                    usage_text,
                    tool_ok.map(i64::from)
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
            tool_ok,
            metadata: match metadata {
                Some(value) => Some(
                    serde_json::from_str(&self.crypto.decrypt(username, &value)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            },
            blocks,
            model: model.map(str::to_string),
            usage: usage.cloned(),
            created_at: now,
        })
    }

    fn messages_for(
        &self,
        session_id: &str,
        owner: &str,
        limit: u32,
        for_provider: bool,
        after: i64,
    ) -> Result<Vec<Message>, String> {
        let conn = self.lock();
        // Goal rows are transcript-only: filter them before the limit.
        let mut statement = conn
            .prepare(&format!(
                "SELECT * FROM (
                   SELECT m.id, m.role, m.content, m.tool_calls, m.tool_call_id, m.name, m.metadata, m.created_at, m.model, m.usage, m.tool_ok
                   FROM messages m JOIN sessions s ON s.id = m.session_id
                   WHERE m.session_id = ?1 AND s.username = ?2 AND m.id > ?4{}
                   ORDER BY m.id DESC LIMIT ?3
                 ) ORDER BY id ASC",
                // assistant_draft placeholders are never transcript or history.
                if for_provider { " AND m.role NOT IN ('command','note','assistant_draft')" } else { " AND m.role <> 'assistant_draft'" }
            ))
            .map_err(|e| e.to_string())?;
        let raw: Vec<MessageRow> = statement
            .query_map(params![session_id, owner, limit, after], |row| {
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
                    row.get(9)?,
                    row.get(10)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(statement);
        drop(conn);
        let mut messages = Vec::with_capacity(raw.len());
        for row in raw {
            messages.push(self.decode_message_row(owner, row)?);
        }
        Ok(messages)
    }

    fn decode_message_row(&self, owner: &str, raw: MessageRow) -> Result<Message, String> {
        let (
            id,
            role,
            content,
            calls,
            tool_call_id,
            name,
            metadata,
            created_at,
            model,
            usage,
            tool_ok,
        ) = raw;
        // Ciphertext is bound to the session owner, not to the viewer.
        let content = self.crypto.decrypt(owner, &content)?;
        let calls = match calls {
            Some(text) => {
                let text = self.crypto.decrypt(owner, &text)?;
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
        Ok(Message {
            id,
            role,
            content,
            tool_calls: calls,
            tool_call_id,
            name,
            tool_ok: tool_ok.map(|value| value != 0),
            metadata: match metadata {
                Some(value) => Some(
                    serde_json::from_str(&self.crypto.decrypt(owner, &value)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            },
            blocks,
            model,
            usage: match usage {
                Some(value) => Some(
                    serde_json::from_str(&self.crypto.decrypt(owner, &value)?)
                        .map_err(|e| e.to_string())?,
                ),
                None => None,
            },
            created_at,
        })
    }

    /// Single owner-scoped message reload without decrypting the transcript.
    pub fn owned_message(&self, id: i64, owner: &str) -> Result<Option<Message>, String> {
        let raw: Option<MessageRow> = self
            .lock()
            .query_row(
                "SELECT m.id, m.role, m.content, m.tool_calls, m.tool_call_id, m.name, m.metadata, m.created_at, m.model, m.usage, m.tool_ok
                 FROM messages m JOIN sessions s ON s.id = m.session_id
                 WHERE m.id = ?1 AND s.username = ?2",
                params![id, owner],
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
                        row.get(9)?,
                        row.get(10)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match raw {
            Some(row) => Ok(Some(self.decode_message_row(owner, row)?)),
            None => Ok(None),
        }
    }

    pub fn list_messages(
        &self,
        session_id: &str,
        username: &str,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        self.messages_for(session_id, username, limit, false, 0)
    }

    pub fn recent_messages(
        &self,
        session_id: &str,
        username: &str,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        self.messages_for(session_id, username, limit, true, 0)
    }

    pub fn provider_messages_after(
        &self,
        session_id: &str,
        username: &str,
        after: i64,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        self.messages_for(session_id, username, limit, true, after)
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
        let sessions: Vec<(String, String, String, Option<String>)> = {
            let mut statement = transaction
                .prepare("SELECT id, username, title, system_prompt FROM sessions")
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
        for (id, username, title, system_prompt) in &sessions {
            let plaintext = old.decrypt(username, title)?;
            let sealed = new.encrypt(username, &plaintext)?;
            let sealed_prompt = system_prompt
                .as_deref()
                .map(|text| {
                    old.decrypt(username, text)
                        .and_then(|plain| new.encrypt(username, &plain))
                })
                .transpose()?;
            transaction
                .execute(
                    "UPDATE sessions SET title = ?1, system_prompt = ?2 WHERE id = ?3",
                    params![sealed, sealed_prompt, id],
                )
                .map_err(|e| e.to_string())?;
        }
        let messages: Vec<RekeyMessageRow> = {
            let mut statement = transaction
                .prepare(
                    "SELECT m.id, s.username, m.content, m.tool_calls, m.metadata, m.usage
                     FROM messages m JOIN sessions s ON s.id = m.session_id",
                )
                .map_err(|e| e.to_string())?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            rows
        };
        for (id, username, content, calls, metadata, usage) in &messages {
            let content = new.encrypt(username, &old.decrypt(username, content)?)?;
            let calls = match calls {
                Some(text) => Some(new.encrypt(username, &old.decrypt(username, text)?)?),
                None => None,
            };
            let metadata = match metadata {
                Some(text) => Some(new.encrypt(username, &old.decrypt(username, text)?)?),
                None => None,
            };
            let usage = match usage {
                Some(text) => Some(new.encrypt(username, &old.decrypt(username, text)?)?),
                None => None,
            };
            transaction
                .execute(
                    "UPDATE messages SET content = ?1, tool_calls = ?2, metadata = ?3, usage = ?5 WHERE id = ?4",
                    params![content, calls, metadata, id, usage],
                )
                .map_err(|e| e.to_string())?;
        }
        crate::automation_store::rekey(&transaction, old, new)?;
        crate::automation_observability_store::rekey(&transaction, old, new)?;
        crate::mcp_event_store::rekey(&transaction, old, new)?;
        crate::function_store::rekey(&transaction, old, new)?;
        crate::compaction_store::rekey(&transaction, old, new)?;
        crate::instruction_state::rekey(&transaction, old, new)?;
        crate::queue_store::rekey(&transaction, old, new)?;
        crate::gate_store::rekey(&transaction, old, new)?;
        crate::policy_store::rekey(&transaction, old, new)?;
        crate::plugin_state::rekey(&transaction, old, new)?;
        crate::kv_store::rekey(&transaction, old, new)?;
        crate::mcp_policy_store::rekey(&transaction, old, new)?;
        crate::user_mcp_store::rekey(&transaction, old, new)?;
        crate::browser::artifacts::rekey(&transaction, old, new)?;
        crate::asset_store::rekey(&transaction, old, new)?;
        crate::capability_store::rekey(&transaction, old, new)?;
        crate::capability_defaults::rekey(&transaction, old, new)?;
        transaction.commit().map_err(|e| e.to_string())?;
        Ok((sessions.len() as u64, messages.len() as u64))
    }
}

#[cfg(test)]
#[path = "db_tests.rs"]
mod tests;
