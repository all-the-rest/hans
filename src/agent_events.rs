//! Global event publishing for agent turns (`run.*`, `message.added`).
//!
//! Kept out of `agent.rs` for the file-size ratchet. Payloads carry ids,
//! roles and a sanitized failure category only — never message content,
//! titles or error text. A cancelled/disconnected turn emits
//! `run.interrupted`; any other failure emits `run.failed` (never both).
//! Subagent children run through the same wrapper and publish for their
//! own session id under the same owner.

use crate::agent::Agent;
use crate::db::{Message, Session};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(crate) const PROVIDER_ERR_PREFIX: &str = "\u{1}provider:";
const ABORTED: &str = "aborted";
const DISCONNECTED: &str = "client disconnected";

impl Agent {
    pub(crate) fn publish_event(&self, username: &str, ty: &str, data: Value) {
        self.events().publish(username, ty, data);
    }

    /// `message.added` for durable user/assistant/tool rows only; internal
    /// command/note/ui rows stay off the global bus.
    pub(crate) fn publish_message_added(
        &self,
        username: &str,
        session_id: &str,
        message: &Message,
    ) {
        if matches!(message.role.as_str(), "user" | "assistant" | "tool") {
            self.publish_event(
                username,
                "message.added",
                json!({
                    "sessionId": session_id,
                    "messageId": message.id,
                    "role": message.role,
                }),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_unlocked(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        model_override: Option<String>,
        pins: &crate::run_pins::RunPins,
    ) -> Result<Message, String> {
        self.run_unlocked_with_message(
            session,
            username,
            text,
            emit,
            cancel,
            depth,
            model_override,
            pins,
            None,
        )
    }

    /// The receipt consumer has already persisted the exact user row and
    /// recorded the durable start. Reuse the normal event/turn lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_unlocked_with_message(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        model_override: Option<String>,
        pins: &crate::run_pins::RunPins,
        accepted_message: Option<crate::queue_run_store::AcceptedUserMessage>,
    ) -> Result<Message, String> {
        self.run_unlocked_with_assets(
            session,
            username,
            text,
            emit,
            cancel,
            depth,
            model_override,
            pins,
            accepted_message,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_unlocked_with_assets(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        depth: u32,
        model_override: Option<String>,
        pins: &crate::run_pins::RunPins,
        accepted_message: Option<crate::queue_run_store::AcceptedUserMessage>,
        assets: Option<&crate::prepared_turn_assets::PreparedTurnAssets>,
    ) -> Result<Message, String> {
        if text.trim().is_empty() {
            return Err("message must not be empty".to_string());
        }
        if text.trim().len() > 128 * 1024 {
            return Err("message exceeds 128 KiB".to_string());
        }
        // Defense in depth (#65): the HTTP gate answers 409 before a turn
        // starts; a direct/internal caller (or a pause racing the fetch)
        // is refused here, before any message row or `run.started`. The
        // check reads this session's own row, so a paused parent never
        // blocks a child session (which has its own unpaused row).
        if self.session_paused(&session.id)? {
            return Err("session is paused".to_string());
        }
        self.publish_event(username, "run.started", json!({"sessionId": session.id}));
        let result = self.run_turn_inner(
            session,
            username,
            text,
            emit,
            cancel,
            depth,
            model_override,
            pins,
            accepted_message,
            assets,
        );
        match result {
            Ok(message) => {
                self.publish_event(
                    username,
                    "run.finished",
                    json!({"sessionId": session.id, "messageId": message.id}),
                );
                Ok(message)
            }
            Err(error) => {
                let (error, category) = match error.strip_prefix(PROVIDER_ERR_PREFIX) {
                    Some(stripped) => (stripped.to_string(), "provider"),
                    None => (error, "internal"),
                };
                if cancel.load(Ordering::Relaxed) || error == ABORTED || error == DISCONNECTED {
                    self.publish_event(
                        username,
                        "run.interrupted",
                        json!({"sessionId": session.id}),
                    );
                } else {
                    self.publish_event(
                        username,
                        "run.failed",
                        json!({"sessionId": session.id, "category": category}),
                    );
                }
                Err(error)
            }
        }
    }
}
