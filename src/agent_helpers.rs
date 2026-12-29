//! Turn helpers kept out of `agent.rs` (ratchet): the merged inbox drain
//! (#57), provider transcript conversion and small accessors. This file is a
//! child module of `agent`, so it can reach the agent's private fields and
//! methods exactly like the code it replaced.

use super::Agent;
use crate::automation_store::InboxMessage;
use crate::db::{Message, Session};
use crate::queue_store::QueueEntry;
use serde_json::{json, Value};

enum DrainItem {
    Automation(InboxMessage),
    Queue(QueueEntry),
}

impl Agent {
    pub fn history_messages(&self) -> u32 {
        self.config.history_messages
    }

    /// Fresh paused check for this session's own row (#65); used by the
    /// run-entry guard in `agent_events.rs`, which cannot see `store`.
    pub(crate) fn session_paused(&self, session_id: &str) -> Result<bool, String> {
        self.store.session_is_paused(session_id)
    }

    /// Effective MCP subset for a child session: the parent's stored subset
    /// (read fresh; a failed read or a missing row fails closed) is a hard cap
    /// and the run pin narrows it. Never `pin.or(parent)`: a pin must not
    /// widen the parent cap.
    pub(crate) fn child_mcp_subset(
        &self,
        parent: &Session,
        username: &str,
        pins: &crate::run_pins::RunPins,
    ) -> Option<Vec<String>> {
        let read = match self.store.get_session(&parent.id, username) {
            Ok(Some(fresh)) => crate::mcp_subset::SessionRead::Stored(fresh.mcp_servers),
            Ok(None) => crate::mcp_subset::SessionRead::Missing,
            Err(_) => crate::mcp_subset::SessionRead::Failed,
        };
        let parent_subset = crate::mcp_subset::cap_after_read(read);
        crate::mcp_subset::effective(pins.mcp_servers.as_deref(), parent_subset.as_deref())
    }

    /// Deliver pending automation inbox entries and queued user prompts as
    /// user messages in one deterministic order: `created_at` ascending,
    /// automation before user queue on ties, then entry id. Each entry is
    /// claimed atomically, so a repeated drain cannot duplicate a message.
    /// Called at run start, at every step boundary, and once on the success
    /// path before `done` — so a prompt queued while a run is active lands
    /// in the transcript (and the stream) when that run finishes. Entries
    /// retained across an interrupt stay pending and drain at the next run.
    ///
    /// #106: returns the first run pin carried by a delivered automation
    /// message (empty when there is none). Later deliveries never replace it.
    pub(crate) fn drain_automation_inbox(
        &self,
        session: &Session,
        username: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<crate::run_pins::RunPins, String> {
        // Held while paused (#65): automation inbox entries and queued
        // user prompts stay pending (never claimed, never dropped) and
        // drain at the next run after resume. Fresh row read, not the
        // possibly-stale session snapshot.
        if self.store.session_is_paused(&session.id)? {
            return Ok(crate::run_pins::RunPins::default());
        }
        let mut pins = crate::run_pins::RunPins::default();
        let mut items: Vec<(i64, u8, String, DrainItem)> = Vec::new();
        if self.app_config.automations.enabled {
            for message in self.store.pending_inbox(&session.id, username)? {
                items.push((
                    message.created_at,
                    0,
                    message.id.clone(),
                    DrainItem::Automation(message),
                ));
            }
        }
        for entry in self.store.list_pending_queue(username, &session.id)? {
            items.push((
                entry.created_at,
                1,
                entry.id.clone(),
                DrainItem::Queue(entry),
            ));
        }
        if items.is_empty() {
            return Ok(pins);
        }
        items.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
        for (_, _, _, item) in items {
            if self.store.session_is_paused(&session.id)? {
                return Ok(pins);
            }
            match item {
                DrainItem::Automation(peeked) => {
                    let Some(claimed) =
                        self.store.claim_inbox(&peeked.id, &session.id, username)?
                    else {
                        continue;
                    };
                    if let Some(drained) =
                        crate::run_pins::RunPins::from_metadata(claimed.metadata.as_ref())
                    {
                        pins.absorb(drained);
                    }
                    let message = self.store.add_message(
                        &session.id,
                        username,
                        crate::db::NewMessage {
                            role: "user",
                            content: &claimed.text,
                            metadata: claimed.metadata.as_ref(),
                            ..Default::default()
                        },
                    )?;
                    self.publish_message_added(username, &session.id, &message);
                    if !emit(&json!({"type": "user", "message": message, "automation": true})) {
                        return Err("client disconnected".to_string());
                    }
                }
                DrainItem::Queue(entry) => {
                    let Some(message) =
                        self.store
                            .deliver_queue_entry(username, &session.id, &entry.id)?
                    else {
                        continue;
                    };
                    self.publish_message_added(username, &session.id, &message);
                    self.store.audit_best_effort(
                        username,
                        "queue.deliver",
                        &format!("{}:{}:{}", session.id, entry.id, message.id),
                        None,
                    );
                    self.publish_event(
                        username,
                        "queue.delivered",
                        json!({
                            "sessionId": session.id,
                            "entryId": entry.id,
                            "messageId": message.id,
                        }),
                    );
                    if !emit(&json!({
                        "type": "user", "message": message,
                        "queued": true, "entryId": entry.id,
                    })) {
                        return Err("client disconnected".to_string());
                    }
                }
            }
        }
        Ok(pins)
    }
}

pub(super) fn to_provider_messages(history: &[Message]) -> Vec<Value> {
    let mut messages = Vec::new();
    let start = history
        .iter()
        .position(|message| message.role == "user")
        .unwrap_or(0);
    for message in &history[start..] {
        match message.role.as_str() {
            "user" => messages.push(json!({"role": "user", "content": message.content})),
            "assistant" => {
                if let Some(calls) = &message.tool_calls {
                    if !calls.is_empty() {
                        let calls: Vec<Value> = calls
                            .iter()
                            .map(|call| {
                                json!({
                                    "id": call.id,
                                    "type": "function",
                                    "function": {
                                        "name": call.name,
                                        "arguments": call.arguments.to_string(),
                                    }
                                })
                            })
                            .collect();
                        let content = if message.content.is_empty() {
                            Value::Null
                        } else {
                            Value::String(message.content.clone())
                        };
                        messages.push(json!({
                            "role": "assistant",
                            "content": content,
                            "tool_calls": calls,
                        }));
                        continue;
                    }
                }
                messages.push(json!({"role": "assistant", "content": message.content}));
            }
            "tool" => messages.push(json!({
                "role": "tool",
                "tool_call_id": message.tool_call_id,
                "name": message.name,
                "content": message.content,
            })),
            _ => {}
        }
    }
    messages
}
