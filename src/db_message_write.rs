//! Message insertion shared with atomic generated-output publication.
use super::*;

impl Store {
    pub(crate) fn add_message_on(
        &self,
        conn: &Connection,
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
}
