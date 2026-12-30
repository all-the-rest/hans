//! Owner-scoped session/message helpers kept out of `db.rs` (ratchet):
//! model-aware session creation, placeholder-message finalisation and
//! single-message deletion.

use crate::db::{now_ms, random_id, Message, Store};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::Value;

/// `(session_id, stored tool_calls, stored usage, stored model)` for an owned message.
type ExistingMessage = (String, Option<String>, Option<String>, Option<String>);

/// One owner-scoped session PATCH, applied as a single transaction (#106
/// follow-up): every requested write commits together or none does. Sealing
/// (title, system prompt) happens before the transaction, so a crypto failure
/// also changes nothing.
#[derive(Default)]
pub struct SessionPatch<'a> {
    /// Compare-and-swap MCP subset: `(expected stored value, new value)`.
    pub mcp_servers: Option<(Option<&'a [String]>, &'a [String])>,
    pub title: Option<&'a str>,
    pub model: Option<&'a str>,
    pub pinned: Option<bool>,
    pub archived: Option<bool>,
    /// `Some(None)` clears, `Some(Some(text))` sets, `None` leaves it.
    pub system_prompt: Option<Option<&'a str>>,
}

/// Optional guard for API validation which depended on a stored model,
/// hard cap or absence of an opted-in capability row. The same transaction
/// prevents races switching the session to an unsupported provider or
/// activating a capability after a concurrent narrowing.
#[derive(Default)]
pub(crate) struct CapabilityPatchGuard<'a> {
    pub expected_model: Option<Option<&'a str>>,
    pub expected_mcp_servers: Option<Option<&'a [String]>>,
    pub require_legacy: bool,
}

/// Result of [`Store::patch_session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchOutcome {
    Updated,
    /// The session does not exist for this owner (or vanished concurrently).
    Missing,
    /// The MCP/capability compare-and-swap lost: the stored value changed
    /// since the read. Keep the existing enum name for API compatibility.
    McpConflict,
}

/// One flags UPDATE shared by [`Store::set_session_flags`] and
/// [`Store::patch_session`] (#55/#76): `None` leaves a flag untouched,
/// archiving stamps `archived_at` once and unarchiving clears it.
fn update_session_flags(
    conn: &rusqlite::Connection,
    id: &str,
    username: &str,
    pinned: Option<bool>,
    archived: Option<bool>,
    now: i64,
) -> Result<usize, rusqlite::Error> {
    conn.execute(
        "UPDATE sessions SET
           pinned = COALESCE(?1, pinned),
           archived = COALESCE(?2, archived),
           archived_at = CASE
               WHEN ?2 IS NULL THEN archived_at
               WHEN ?2 = 1 THEN COALESCE(archived_at, ?3)
               ELSE NULL
             END,
           updated_at = ?3
         WHERE id = ?4 AND username = ?5",
        params![
            pinned.map(|value| value as i32),
            archived.map(|value| value as i32),
            now,
            id,
            username
        ],
    )
}

impl Store {
    /// Create a session bound to an agent, an optional parent and an optional
    /// model id. `create_agent_session` delegates here with `None`.
    pub fn create_agent_session_model(
        &self,
        username: &str,
        title: &str,
        agent: &str,
        parent_id: Option<&str>,
        model: Option<&str>,
    ) -> Result<crate::db::Session, String> {
        self.create_agent_session_model_mcp(username, title, agent, parent_id, model, None)
    }

    /// Like [`Self::create_agent_session_model`] with an optional
    /// per-session MCP server selection (#78; `None` = legacy).
    /// Callers must already have intersected the selection with the
    /// creator's role permissions — this store only persists it.
    pub fn create_agent_session_model_mcp(
        &self,
        username: &str,
        title: &str,
        agent: &str,
        parent_id: Option<&str>,
        model: Option<&str>,
        mcp_servers: Option<&[String]>,
    ) -> Result<crate::db::Session, String> {
        self.create_agent_session_full(username, title, agent, parent_id, model, mcp_servers, None)
    }

    /// Full creation path: additionally stores the owner-provided session
    /// system prompt (#108). The caller validates the type; this store
    /// re-checks the shared length/control-character invariant, seals the
    /// text with the owner key and persists it (empty = `None`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_session_full(
        &self,
        username: &str,
        title: &str,
        agent: &str,
        parent_id: Option<&str>,
        model: Option<&str>,
        mcp_servers: Option<&[String]>,
        system_prompt: Option<&str>,
    ) -> Result<crate::db::Session, String> {
        self.create_agent_session_with_selection(
            username,
            title,
            agent,
            parent_id,
            model,
            mcp_servers,
            system_prompt,
            None,
        )
    }

    /// The selection is owner intent, not authorization. Insert it with
    /// the session row, in the same IMMEDIATE transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_session_with_selection(
        &self,
        username: &str,
        title: &str,
        agent: &str,
        parent_id: Option<&str>,
        model: Option<&str>,
        mcp_servers: Option<&[String]>,
        system_prompt: Option<&str>,
        selection: Option<&crate::runtime_capability::SessionSelection>,
    ) -> Result<crate::db::Session, String> {
        let spec = crate::agents::find(agent).ok_or_else(|| format!("unknown agent: {agent}"))?;
        let id = random_id("ses_");
        let now = now_ms();
        let title: String = title.chars().take(200).collect();
        let sealed = self.crypto().encrypt(username, &title)?;
        let system_prompt = system_prompt.filter(|value| !value.is_empty());
        if let Some(value) = system_prompt {
            crate::session_prompt::validate(value)?;
        }
        let sealed_prompt = system_prompt
            .map(|value| self.crypto().encrypt(username, value))
            .transpose()?;
        let model = model.filter(|value| !value.is_empty());
        let mut mcp_servers_text = mcp_servers
            .map(|servers| serde_json::to_string(servers).unwrap_or_else(|_| "[]".to_string()));
        let mut conn = self.lock();
        // Parent validation and INSERT must share one IMMEDIATE transaction so
        // a concurrent session-tree delete cannot remove the parent between
        // the check and the child insert (which would orphan a descendant).
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if let Some(parent) = parent_id {
            let belongs: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
                    params![parent, username],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            if !belongs {
                return Err("parent session not found".to_string());
            }
            let parent_state =
                crate::capability_store::read_selection_on(&tx, self.crypto(), username, parent)?;
            match (parent_state, selection) {
                (None, None) => {}
                (Some(parent_state), Some(child)) => {
                    if child.workspace_root != parent_state.selection.workspace_root {
                        return Err("parent runtime scope changed concurrently".to_string());
                    }
                    // If the parent's hard cap narrowed after the caller
                    // resolved defaults, the child stores that latest
                    // intersection, never the older broader selection.
                    let parent_cap: Option<String> = tx
                        .query_row(
                            "SELECT mcp_servers FROM sessions WHERE id=?1 AND username=?2",
                            params![parent, username],
                            |row| row.get(0),
                        )
                        .map_err(|e| e.to_string())?;
                    let parent_cap = parent_cap
                        .map(|raw| serde_json::from_str::<Vec<String>>(&raw))
                        .transpose()
                        .map_err(|_| "invalid parent MCP cap".to_string())?;
                    let effective =
                        crate::mcp_subset::effective(mcp_servers, parent_cap.as_deref());
                    mcp_servers_text = effective
                        .map(|names| serde_json::to_string(&names))
                        .transpose()
                        .map_err(|e| e.to_string())?;
                }
                _ => return Err("parent runtime scope changed concurrently".to_string()),
            }
        }
        tx.execute(
            "INSERT INTO sessions (id, username, title, agent, parent_id, model, created_at, updated_at, mcp_servers, system_prompt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8, ?9)",
            params![
                id,
                username,
                sealed,
                spec.id,
                parent_id,
                model,
                now,
                mcp_servers_text,
                sealed_prompt
            ],
        )
        .map_err(|e| e.to_string())?;
        if let Some(selection) = selection {
            if !crate::capability_store::patch_selection_on(
                &tx,
                self.crypto(),
                username,
                &id,
                None,
                selection,
            )? {
                return Err("cannot initialize session capability selection".to_string());
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        drop(conn);
        self.get_session(&id, username)?
            .ok_or_else(|| "session not found after insert".to_string())
    }

    /// Replace a placeholder message's content (and optionally its tool
    /// calls, usage and model) in place. `None` for tool calls/usage/model
    /// keeps the stored value. Returns the reloaded message, or `Ok(None)`
    /// when no message with this id belongs to `username`.
    pub fn finalise_message(
        &self,
        id: &str,
        username: &str,
        content: &str,
        tool_calls: Option<&Value>,
        usage: Option<&Value>,
        model: Option<&str>,
    ) -> Result<Option<Message>, String> {
        let id: i64 = match id.parse() {
            Ok(id) => id,
            Err(_) => return Ok(None),
        };
        let conn = self.lock();
        let existing: Option<ExistingMessage> = conn
            .query_row(
                "SELECT m.session_id, m.tool_calls, m.usage, m.model FROM messages m JOIN sessions s ON s.id = m.session_id WHERE m.id = ?1 AND s.username = ?2",
                params![id, username],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((session_id, stored_calls, stored_usage, stored_model)) = existing else {
            return Ok(None);
        };
        let sealed_content = self.crypto().encrypt(username, content)?;
        let calls_text = match tool_calls {
            Some(value) => Some(self.crypto().encrypt(
                username,
                &serde_json::to_string(value).map_err(|e| e.to_string())?,
            )?),
            None => stored_calls,
        };
        let usage_text = match usage {
            Some(value) => Some(self.crypto().encrypt(
                username,
                &serde_json::to_string(value).map_err(|e| e.to_string())?,
            )?),
            None => stored_usage,
        };
        let model_text = model.or(stored_model.as_deref());
        let now = now_ms();
        conn.execute(
            "UPDATE messages SET role = 'assistant', content = ?1, tool_calls = ?2, usage = ?3, model = ?4, metadata = NULL WHERE id = ?5",
            params![sealed_content, calls_text, usage_text, model_text, id],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE sessions SET updated_at = ?1 WHERE id = ?2 AND username = ?3",
            params![now, session_id, username],
        )
        .map_err(|e| e.to_string())?;
        drop(conn);
        self.owned_message(id, username)
    }

    /// Set (or clear with `None`) the owner-provided system prompt of an
    /// owned session (#108). The text is sealed with the owner key; the
    /// caller validates the type and this store re-checks the shared
    /// length/control-character invariant. Returns `false` for
    /// foreign/unknown sessions, so the HTTP layer keeps the uniform 404
    /// contract.
    pub fn set_session_system_prompt(
        &self,
        id: &str,
        username: &str,
        prompt: Option<&str>,
    ) -> Result<bool, String> {
        let prompt = prompt.filter(|value| !value.is_empty());
        if let Some(value) = prompt {
            crate::session_prompt::validate(value)?;
        }
        let sealed = prompt
            .map(|value| self.crypto().encrypt(username, value))
            .transpose()?;
        let changes = self
            .lock()
            .execute(
                "UPDATE sessions SET system_prompt = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![sealed, now_ms(), id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    /// Set (or clear, with `None` filtered by the caller) the stored model
    /// for an owned session. Returns `false` for foreign/unknown sessions.
    pub fn set_session_model(&self, id: &str, username: &str, model: &str) -> Result<bool, String> {
        let changes = self
            .lock()
            .execute(
                "UPDATE sessions SET model = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![model, now_ms(), id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    /// Set the stored MCP subset for an owned session (#106, narrowing PATCH).
    /// Test-only: production goes through [`Self::patch_session`], which runs
    /// this CAS together with every other PATCH write in one transaction.
    /// The caller has already validated every name against the owner's live
    /// permissions. `expected` is the value the narrowing check ran against:
    /// the UPDATE is a compare-and-swap, so a concurrent change between read
    /// and write affects zero rows instead of overwriting blindly. Returns
    /// `false` for foreign/unknown sessions or a lost race.
    #[cfg(test)]
    pub fn set_session_mcp_servers(
        &self,
        id: &str,
        username: &str,
        expected: Option<&[String]>,
        servers: &[String],
    ) -> Result<bool, String> {
        let outcome = self.patch_session(
            id,
            username,
            SessionPatch {
                mcp_servers: Some((expected, servers)),
                ..Default::default()
            },
        )?;
        Ok(matches!(outcome, PatchOutcome::Updated))
    }

    /// Apply one owner-scoped PATCH atomically (#106 follow-up): the MCP
    /// compare-and-swap and the rename/model/flags/prompt writes share one
    /// IMMEDIATE transaction. A lost CAS or a missing row rolls everything
    /// back, so a failure can never answer 409/404/500 with a subset already
    /// committed.
    pub fn patch_session(
        &self,
        id: &str,
        username: &str,
        patch: SessionPatch<'_>,
    ) -> Result<PatchOutcome, String> {
        self.patch_session_with_selection(id, username, patch, None)
    }

    /// Extend the existing PATCH transaction; an optional observed
    /// revision and new selection travel together. None leaves the
    /// capability row untouched, preserving the old API behaviour.
    pub fn patch_session_with_selection(
        &self,
        id: &str,
        username: &str,
        patch: SessionPatch<'_>,
        capabilities: Option<(Option<i64>, &crate::runtime_capability::SessionSelection)>,
    ) -> Result<PatchOutcome, String> {
        self.patch_session_guarded(
            id,
            username,
            patch,
            capabilities,
            CapabilityPatchGuard::default(),
        )
    }

    pub(crate) fn patch_session_guarded(
        &self,
        id: &str,
        username: &str,
        patch: SessionPatch<'_>,
        capabilities: Option<(Option<i64>, &crate::runtime_capability::SessionSelection)>,
        guard: CapabilityPatchGuard<'_>,
    ) -> Result<PatchOutcome, String> {
        // Seal and serialize before taking the lock: these can fail, and a
        // failure must not leave a partially written row.
        let title = match patch.title {
            Some(title) => {
                let title: String = title.chars().take(200).collect();
                Some(self.crypto().encrypt(username, &title)?)
            }
            None => None,
        };
        let prompt = match patch.system_prompt {
            Some(Some(text)) if !text.is_empty() => {
                crate::session_prompt::validate(text)?;
                Some(Some(self.crypto().encrypt(username, text)?))
            }
            Some(_) => Some(None),
            None => None,
        };
        let (mcp_text, expected) = match patch.mcp_servers {
            Some((expected, servers)) => {
                crate::mcp_subset::ensure_narrowing(expected, servers)?;
                (
                    Some(serde_json::to_string(servers).map_err(|e| e.to_string())?),
                    expected
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|e| e.to_string())?,
                )
            }
            None => (None, None),
        };
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?1 AND username = ?2)",
                params![id, username],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Ok(PatchOutcome::Missing);
        }
        if let Some(expected) = guard.expected_model {
            let current: Option<String> = tx
                .query_row(
                    "SELECT model FROM sessions WHERE id=?1 AND username=?2",
                    params![id, username],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            if current.as_deref() != expected {
                return Ok(PatchOutcome::McpConflict);
            }
        }
        if let Some(expected) = guard.expected_mcp_servers {
            let current: Option<String> = tx
                .query_row(
                    "SELECT mcp_servers FROM sessions WHERE id=?1 AND username=?2",
                    params![id, username],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            let current = current
                .map(|raw| serde_json::from_str::<Vec<String>>(&raw))
                .transpose()
                .map_err(|_| "invalid session MCP cap".to_string())?;
            if current.as_deref() != expected {
                return Ok(PatchOutcome::McpConflict);
            }
        }
        if guard.require_legacy {
            let initialized:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM session_capabilities WHERE session_id=?1 AND username=?2)",
                params![id,username],|row|row.get(0)).map_err(|e|e.to_string())?;
            if initialized {
                return Ok(PatchOutcome::McpConflict);
            }
        }
        if let Some((expected, selection)) = capabilities {
            if !crate::capability_store::patch_selection_on(
                &tx,
                self.crypto(),
                username,
                id,
                expected,
                selection,
            )? {
                return Ok(PatchOutcome::McpConflict);
            }
        }
        if let Some(text) = &mcp_text {
            let changes = tx
                .execute(
                    "UPDATE sessions SET mcp_servers = ?1, updated_at = ?2 \
                     WHERE id = ?3 AND username = ?4 AND mcp_servers IS ?5",
                    params![text, now, id, username, expected],
                )
                .map_err(|e| e.to_string())?;
            if changes == 0 {
                // Dropping the transaction rolls back every write below.
                return Ok(PatchOutcome::McpConflict);
            }
        }
        if let Some(title) = &title {
            tx.execute(
                "UPDATE sessions SET title = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![title, now, id, username],
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(model) = patch.model {
            tx.execute(
                "UPDATE sessions SET model = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![model, now, id, username],
            )
            .map_err(|e| e.to_string())?;
        }
        if patch.pinned.is_some() || patch.archived.is_some() {
            update_session_flags(&tx, id, username, patch.pinned, patch.archived, now)
                .map_err(|e| e.to_string())?;
        }
        if let Some(prompt) = &prompt {
            tx.execute(
                "UPDATE sessions SET system_prompt = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                params![prompt, now, id, username],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(PatchOutcome::Updated)
    }

    /// Set (or clear) `pinned`/`archived` for an owned session (#55).
    /// `None` leaves that flag untouched. Returns `false` for
    /// foreign/unknown sessions. #76: archiving stamps `archived_at`
    /// (preserving an existing archive time on repeated PATCH), unarchiving
    /// clears it so the grace clock restarts on a later archive.
    pub fn set_session_flags(
        &self,
        id: &str,
        username: &str,
        pinned: Option<bool>,
        archived: Option<bool>,
    ) -> Result<bool, String> {
        let now = now_ms();
        let conn = self.lock();
        let changes = update_session_flags(&conn, id, username, pinned, archived, now)
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    /// Set (pause) or clear (resume) the paused state of an owned session
    /// (#65). Returns the updated session plus whether the state actually
    /// changed; `Ok(None)` for foreign/unknown ids so the HTTP layer can
    /// answer 404 without leaking existence. `paused_at` is a plain
    /// timestamp (not secret text), so it needs no rekey. The check and
    /// the update happen under one lock hold, racing callers see the
    /// settled state.
    pub fn set_paused(
        &self,
        username: &str,
        id: &str,
        paused: bool,
    ) -> Result<Option<(crate::db::Session, bool)>, String> {
        let now = now_ms();
        let changed = {
            let conn = self.lock();
            let current: Option<Option<i64>> = conn
                .query_row(
                    "SELECT paused_at FROM sessions WHERE id = ?1 AND username = ?2",
                    params![id, username],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            let Some(current) = current else {
                return Ok(None);
            };
            let changed = current.is_some() != paused;
            if changed {
                conn.execute(
                    "UPDATE sessions SET paused_at = ?1, updated_at = ?2 WHERE id = ?3 AND username = ?4",
                    params![paused.then_some(now), now, id, username],
                )
                .map_err(|e| e.to_string())?;
            }
            changed
        };
        let session = self
            .get_session(id, username)?
            .ok_or_else(|| "session not found".to_string())?;
        Ok(Some((session, changed)))
    }

    /// Fresh paused check by session id (any owner): the agent re-reads
    /// this at run entry and at every drain because the `Session` snapshot
    /// a turn started with may predate a pause. Unknown ids are not paused.
    pub fn session_is_paused(&self, id: &str) -> Result<bool, String> {
        self.lock()
            .query_row(
                "SELECT paused_at IS NOT NULL FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())
            .map(|value| value.unwrap_or(false))
    }

    /// Delete one message owned by `username`. Foreign or unknown ids are
    /// simply `false` (existence must not leak).
    pub fn delete_message(&self, id: &str, username: &str) -> Result<bool, String> {
        let id: i64 = match id.parse() {
            Ok(id) => id,
            Err(_) => return Ok(false),
        };
        let changes = self
            .lock()
            .execute(
                "DELETE FROM messages WHERE id = ?1 AND EXISTS (SELECT 1 FROM sessions s WHERE s.id = messages.session_id AND s.username = ?2)",
                params![id, username],
            )
            .map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }
}

/// Redacted `Debug` for [`crate::db::Session`] (#113): `system_prompt` is
/// decrypted owner text and must never reach a log or panic message. Every
/// other field keeps the shape of the former derive.
impl std::fmt::Debug for crate::db::Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("title", &self.title)
            .field("agent", &self.agent)
            .field("parent_id", &self.parent_id)
            .field("shared_public", &self.shared_public)
            .field("model", &self.model)
            .field("pinned", &self.pinned)
            .field("archived", &self.archived)
            .field("mcp_servers", &self.mcp_servers)
            .field(
                "system_prompt",
                &self.system_prompt.as_ref().map(|_| "<redacted>"),
            )
            .field("paused", &self.paused)
            .field("paused_at", &self.paused_at)
            .field("fork_of", &self.fork_of)
            .field("fork_before_message_id", &self.fork_before_message_id)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}
