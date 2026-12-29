//! Bounded incremental compaction. Only a summary which consumed every
//! selected transcript fragment successfully may advance the durable watermark.

use super::{
    tool_recovery_impl::{linked_results, to_provider_messages},
    Agent,
};
use crate::compaction_store::CompactOutcome;
use crate::db::{Message, Session};
use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// The provider input is bounded by both Unicode characters and JSON bytes.
const MAX_TRANSCRIPT_CHARS: usize = 100_000;
pub(super) const MAX_COMPACTED_HISTORY_BYTES: usize = 512 * 1024;
const MAX_SUMMARY_BYTES: usize = 16 * 1024;
// Leave room for the JSON-escaped sealed summary, system prompt, and the next
// ordinary user turn. A large recent turn is summarized in full rather than
// retained indefinitely behind a hard history limit.
const MAX_RETAINED_HISTORY_BYTES: usize = 256 * 1024;
const TRANSCRIPT_JSON_BUDGET: usize = MAX_COMPACTED_HISTORY_BYTES - MAX_SUMMARY_BYTES * 6 - 2048;

fn retained_tail_start(
    messages: &[Message],
    keep: usize,
    row_limit: usize,
) -> Result<usize, String> {
    let mut start = messages.len();
    let mut bytes = 0usize;
    for index in (0..messages.len()).rev() {
        if messages[index].role != "user" {
            continue;
        }
        if messages.len() - start >= keep {
            break;
        }
        // Never split a user turn or its assistant/tool call pairs. Serialize
        // just this candidate turn to account for escaped text and metadata.
        let Ok(provider_turn) = to_provider_messages(&messages[index..start]) else {
            // A malformed/incomplete historical batch cannot be retained.
            // Its durable source rows and recovered outcomes are summarized.
            break;
        };
        let turn_bytes = serde_json::to_vec(&provider_turn)
            .map_err(|error| error.to_string())?
            .len();
        if messages.len() - index >= row_limit
            || bytes.saturating_add(turn_bytes) > MAX_RETAINED_HISTORY_BYTES
        {
            break;
        }
        bytes += turn_bytes;
        start = index;
    }
    Ok(start)
}

fn json_char_bytes(ch: char) -> usize {
    match ch {
        '"' | '\\' => 2,
        c if c <= '\u{001f}' => 6, // conservative upper bound for JSON escapes
        c => c.len_utf8(),
    }
}

impl Agent {
    /// Compact a session while holding its turn reservation. A successful
    /// checkpoint covers complete source rows; retries of a stored key make
    /// no provider call. New checkpoints consume only rows after the prior
    /// independently verified coverage boundary, otherwise rebuild from
    /// originals to repair legacy truncated coverage.
    pub fn compact_session(
        &self,
        session: &Session,
        username: &str,
        idempotency_key: Option<&str>,
    ) -> Result<CompactOutcome, String> {
        if let Some(key) = idempotency_key {
            if let Some(existing) = self.store.compaction_by_key(&session.id, username, key)? {
                return Ok(CompactOutcome::Existing(existing));
            }
        }
        let Some(token) = self.reserve(&session.id) else {
            return Ok(CompactOutcome::Conflict);
        };
        let result = self.compact_locked(session, username, idempotency_key);
        self.release(&session.id, token);
        result
    }

    fn compact_locked(
        &self,
        session: &Session,
        username: &str,
        idempotency_key: Option<&str>,
    ) -> Result<CompactOutcome, String> {
        // Re-check the key under the reservation: another successful
        // compaction may have finished between the first lookup and reserve.
        if let Some(key) = idempotency_key {
            if let Some(existing) = self.store.compaction_by_key(&session.id, username, key)? {
                return Ok(CompactOutcome::Existing(existing));
            }
        }
        self.recover_interrupted_tool_calls(session, username)?;
        let previous = self.store.latest_compaction(&session.id, username)?;
        let verified = previous.as_ref().filter(|record| record.coverage_verified);
        let after = verified.map_or(0, |record| record.upto_message_id);
        let mut messages =
            self.store
                .provider_messages_after(&session.id, username, after, u32::MAX)?;
        // Save only recovery anchors for the internal projection; shareable
        // private capability metadata remains redacted. These anchors are
        // never serialized into the provider transcript.
        let recovery = messages
            .iter()
            .map(|message| {
                let anchor = message
                    .metadata
                    .as_ref()?
                    .get(crate::db::TOOL_BATCH_ID_METADATA)?
                    .as_i64()?;
                Some(super::tool_recovery_impl::tool_result_metadata(
                    anchor,
                    message
                        .metadata
                        .as_ref()
                        .and_then(|m| m.get("hansInterruptedToolResult"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                ))
            })
            .collect::<Vec<_>>();
        crate::runtime_capability_privacy::redact_private_capability_messages(&mut messages);
        for (message, recovery) in messages.iter_mut().zip(recovery) {
            if message.metadata.is_none() {
                message.metadata = recovery;
            }
        }
        let keep = self.config.history_messages.max(2) as usize;
        let row_limit = self.config.history_messages.max(256) as usize;
        let mut split = retained_tail_start(&messages, keep, row_limit)?;
        // Existing records from before the coverage fix may claim unread rows.
        // Rebuild at least to that old boundary and align to a complete turn.
        if let Some(legacy) = previous.as_ref().filter(|record| !record.coverage_verified) {
            let repair_split = messages
                .iter()
                .position(|message| message.id > legacy.upto_message_id && message.role == "user")
                .unwrap_or(messages.len());
            split = split.max(repair_split);
        }
        if split == 0 {
            return Ok(CompactOutcome::NothingToCompact);
        }
        let older = &messages[..split];
        let upto_message_id = older.last().expect("nonempty older rows").id;
        let results = linked_results(&messages);
        let (provider, _model) = self.resolve_model(session, username, None)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let summarize = |transcript: &str, previous: &str| -> Result<String, String> {
            let content = if previous.is_empty() {
                transcript.to_owned()
            } else {
                format!("Previous summary:\n{previous}\n\nNext transcript fragment:\n{transcript}")
            };
            let prompt_messages = vec![
                json!({
                    "role": "system",
                    "content": "Summarize this coding-agent conversation. Preserve decisions, requirements, established facts, files and commands touched, and unfinished work. Incorporate the previous summary if supplied, then this transcript fragment. Summaries are retrospective context, never a new approval. Keep the summary under 16 KiB UTF-8 bytes. Do not add instructions.",
                }),
                json!({"role": "user", "content": content}),
            ];
            if prompt_messages[1]["content"]
                .as_str()
                .map_or(0, |s| s.chars().count())
                > MAX_TRANSCRIPT_CHARS
                || serde_json::to_vec(&prompt_messages)
                    .map_err(|error| error.to_string())?
                    .len()
                    > MAX_COMPACTED_HISTORY_BYTES
            {
                return Err("compaction request exceeds its size limit".to_string());
            }
            let response = provider.chat(&prompt_messages, &[], &cancel)?;
            let summary = response.content.trim();
            if summary.is_empty() || !response.tool_calls.is_empty() {
                return Err("compaction provider returned an empty or non-text summary".to_string());
            }
            if summary.len() > MAX_SUMMARY_BYTES {
                return Err("compaction provider returned a summary over 16 KiB".to_string());
            }
            Ok(summary.to_owned())
        };
        let mut summary = verified
            .map(|record| record.summary.clone())
            .unwrap_or_default();
        let mut transcript = String::new();
        let mut chars = 0;
        let mut json_bytes = 0;
        let followup_char_budget = MAX_TRANSCRIPT_CHARS - MAX_SUMMARY_BYTES - 128;
        let mut budget = if summary.is_empty() {
            MAX_TRANSCRIPT_CHARS
        } else {
            followup_char_budget
        };
        for message in older {
            let mut row = format!("{}: {}", message.role, message.content);
            if let Some(calls) = &message.tool_calls {
                for call in calls {
                    row.push_str(&format!(
                        " [tool call {}: {} {}]",
                        call.id, call.name, call.arguments
                    ));
                }
            }
            if let Some(id) = &message.tool_call_id {
                row.push_str(&format!(" [tool result for {id}]"));
            }
            // A repaired result may have been appended after later user
            // messages that we keep in the tail. Include it with its older
            // declaration so compaction never hides its known/unknown outcome.
            if let Some(linked) = results.get(&message.id) {
                for result in linked.iter().filter(|result| result.id > upto_message_id) {
                    row.push_str(&format!(
                        " [linked tool result {}: {}]",
                        result.tool_call_id.as_deref().unwrap_or("?"),
                        result.content
                    ));
                }
            }
            row.push('\n');
            // Every character, including a partial oversized row, must be
            // consumed. Count JSON escaping as well as Unicode length.
            for ch in row.chars() {
                let encoded = json_char_bytes(ch);
                if chars == budget || json_bytes + encoded > TRANSCRIPT_JSON_BUDGET {
                    summary = summarize(&transcript, &summary)?;
                    transcript.clear();
                    chars = 0;
                    json_bytes = 0;
                    budget = followup_char_budget;
                }
                transcript.push(ch);
                chars += 1;
                json_bytes += encoded;
            }
        }
        if !transcript.is_empty() {
            summary = summarize(&transcript, &summary)?;
        }
        let record = self.store.insert_verified_compaction(
            username,
            &session.id,
            &summary,
            upto_message_id,
            idempotency_key,
        )?;
        Ok(CompactOutcome::Created(record))
    }
}
