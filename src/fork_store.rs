//! Fork-from-message (#55): one immediate transaction creates the new owned
//! session and copies every source message older than the boundary. Copied
//! fields are decrypted with the owner key and re-encrypted fresh, never
//! byte-copied. The source session and its rows are never modified; child
//! (subagent) sessions keep pointing at the source — a fork has no parent.

use crate::db::{now_ms, random_id, Session, Store, TOOL_BATCH_ID_METADATA};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use std::collections::BTreeMap;

/// `(sealed title, agent, model, mcp subset, sealed system prompt)`.
type ForkSource = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

type RawMessage = (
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

impl Store {
    /// Fork `source_id` at `before_message_id`. Returns `Ok(None)` when the
    /// boundary message does not belong to the source session (the caller
    /// already verified the source is owned by `username`, so `None` is a
    /// plain 400, never an existence leak). The new session keeps the
    /// source agent and stored model, a ` (fork)` title suffix, and
    /// `fork_of`/`fork_before_message_id` markers pointing at the source.
    pub fn fork_session(
        &self,
        username: &str,
        source_id: &str,
        before_message_id: i64,
    ) -> Result<Option<Session>, String> {
        self.fork_session_with_selection(username, source_id, before_message_id, None)
    }

    pub(crate) fn fork_session_with_selection(
        &self,
        username: &str,
        source_id: &str,
        before_message_id: i64,
        validated: Option<(i64, &crate::runtime_capability::SessionSelection)>,
    ) -> Result<Option<Session>, String> {
        let crypto = self.crypto().clone();
        let new_id = random_id("ses_");
        let now = now_ms();
        {
            let mut conn = self.lock();
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let source: Option<ForkSource> = transaction
                .query_row(
                    "SELECT title, agent, model, mcp_servers, system_prompt FROM sessions WHERE id = ?1 AND username = ?2",
                    params![source_id, username],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|error| error.to_string())?;
            let Some((sealed_title, agent, model, mcp_servers, sealed_prompt)) = source else {
                return Ok(None);
            };
            let boundary_ok: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM messages WHERE id = ?1 AND session_id = ?2)",
                    params![before_message_id, source_id],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if !boundary_ok {
                return Ok(None);
            }
            let selection = crate::runtime_capability_fork::fork_selection_on(
                &transaction,
                &crypto,
                username,
                source_id,
                validated,
                mcp_servers.as_deref(),
            )?;
            let raw: Vec<RawMessage> = {
                let mut statement = transaction
                    .prepare(
                        "SELECT id, role, content, tool_calls, tool_call_id, name, metadata,
                                created_at, model, usage, tool_ok
                           FROM messages WHERE session_id = ?1 AND id < ?2 ORDER BY id ASC",
                    )
                    .map_err(|error| error.to_string())?;
                let collected = statement
                    .query_map(params![source_id, before_message_id], |row| {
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
                    .map_err(|error| error.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| error.to_string())?;
                collected
            };
            let title_plain = crypto.decrypt(username, &sealed_title)?;
            let base = title_plain.trim();
            let fork_title: String = if base.is_empty() {
                "(fork)".to_string()
            } else {
                format!("{base} (fork)")
            };
            let fork_title: String = fork_title.chars().take(200).collect();
            let sealed_fork_title = crypto.encrypt(username, &fork_title)?;
            // #108: a fork keeps the source's owner-provided session prompt,
            // re-sealed for the same owner instead of byte-copied.
            let fork_prompt = match sealed_prompt {
                Some(text) => Some(crypto.encrypt(username, &crypto.decrypt(username, &text)?)?),
                None => None,
            };
            transaction
                .execute(
                    "INSERT INTO sessions
                     (id, username, title, agent, parent_id, shared_public, model,
                      pinned, archived, fork_of, fork_before_message_id, created_at, updated_at, mcp_servers, system_prompt)
                     VALUES (?1, ?2, ?3, ?4, NULL, 0, ?5, 0, 0, ?6, ?7, ?8, ?8, ?9, ?10)",
                    params![
                        new_id,
                        username,
                        sealed_fork_title,
                        agent,
                        model,
                        source_id,
                        before_message_id,
                        now,
                        mcp_servers,
                        fork_prompt
                    ],
                )
                .map_err(|error| error.to_string())?;
            if let Some(selection) = selection.as_ref() {
                if !crate::capability_store::patch_selection_on(
                    &transaction,
                    &crypto,
                    username,
                    &new_id,
                    None,
                    selection,
                )? {
                    return Err(crate::runtime_capability_fork::FORK_CONFLICT.to_string());
                }
            }
            let mut copied_assistants = BTreeMap::<i64, i64>::new();
            for (
                source_message_id,
                role,
                content,
                calls,
                call_id,
                name,
                metadata,
                created_at,
                msg_model,
                usage,
                tool_ok,
            ) in raw
            {
                let content = crypto.encrypt(username, &crypto.decrypt(username, &content)?)?;
                let calls = match calls {
                    Some(text) => {
                        Some(crypto.encrypt(username, &crypto.decrypt(username, &text)?)?)
                    }
                    None => None,
                };
                let metadata = match metadata {
                    Some(text) => {
                        let plain = crypto.decrypt(username, &text)?;
                        if role == "tool" {
                            let mut value: Value =
                                serde_json::from_str(&plain).map_err(|error| error.to_string())?;
                            if let Some(object) = value.as_object_mut() {
                                object.remove("generatedOutput");
                            }
                            if let Some(old_anchor) =
                                value.get(TOOL_BATCH_ID_METADATA).and_then(Value::as_i64)
                            {
                                if let Some(new_anchor) = copied_assistants.get(&old_anchor) {
                                    value[TOOL_BATCH_ID_METADATA] = Value::from(*new_anchor);
                                }
                            }
                            Some(
                                crypto.encrypt(
                                    username,
                                    &serde_json::to_string(&value)
                                        .map_err(|error| error.to_string())?,
                                )?,
                            )
                        } else {
                            Some(crypto.encrypt(username, &plain)?)
                        }
                    }
                    None => None,
                };
                let usage = match usage {
                    Some(text) => {
                        Some(crypto.encrypt(username, &crypto.decrypt(username, &text)?)?)
                    }
                    None => None,
                };
                transaction
                    .execute(
                        "INSERT INTO messages
                         (session_id, role, content, tool_calls, tool_call_id, name, metadata, created_at, model, usage, tool_ok)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        params![
                            new_id,
                            role,
                            content,
                            calls,
                            call_id,
                            name,
                            metadata,
                            created_at,
                            msg_model,
                            usage,
                            tool_ok
                        ],
                    )
                    .map_err(|error| error.to_string())?;
                if role == "assistant" {
                    copied_assistants.insert(source_message_id, transaction.last_insert_rowid());
                }
            }
            transaction.commit().map_err(|error| error.to_string())?;
        }
        self.get_session(&new_id, username)
    }
}
