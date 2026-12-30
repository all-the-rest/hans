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
    tail_limit: usize,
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
        if messages.len() - index >= row_limit || bytes.saturating_add(turn_bytes) > tail_limit {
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
        let result = self.compact_locked_with_plan(session, username, idempotency_key, None);
        self.release(&session.id, token);
        result
    }

    pub(super) fn compact_locked_with_plan(
        &self,
        session: &Session,
        username: &str,
        idempotency_key: Option<&str>,
        plan: Option<&super::auto_compaction_impl::AutoPlan<'_>>,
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
        if let Some(plan) = plan {
            (plan.guard)()?;
            if !self
                .store
                .auto_compaction_source_fits(&session.id, username, after)?
            {
                return Err(
                    "automatic compaction source exceeds safety limits; manual compaction required"
                        .into(),
                );
            }
        }
        let mut messages =
            self.store
                .provider_messages_after(&session.id, username, after, u32::MAX)?;
        let keep = self.config.history_messages.max(2) as usize;
        let row_limit = self.config.history_messages.max(256) as usize;
        let mut summary_limit = MAX_SUMMARY_BYTES;
        let mut tail_limit = MAX_RETAINED_HISTORY_BYTES;
        let current_start = if let Some(plan) = plan {
            let start = messages
                .iter()
                .position(|row| row.id == plan.current_start && row.role == "user")
                .ok_or("automatic compaction current turn missing")?;
            if start == 0 {
                return Ok(CompactOutcome::NothingToCompact);
            }
            let current = to_provider_messages(&messages[start..])?;
            let current_est = plan.budget.estimate(&current, &[])?;
            summary_limit = plan.budget.summary_limit(plan.request_base, current_est)?;
            let room = plan
                .budget
                .soft
                .saturating_sub(plan.request_base)
                .saturating_sub((summary_limit as u64).saturating_mul(6))
                .saturating_sub(512);
            tail_limit = tail_limit.min(room as usize);
            Some(start)
        } else {
            None
        };
        // Estimate retained provider rows with original owner-visible data;
        // redact private machine-generated fields only in the summary projection.
        let raw_split = if plan.is_some() {
            Some(retained_tail_start(&messages, keep, row_limit, tail_limit)?)
        } else {
            None
        };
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
        let mut split = match raw_split {
            Some(split) => split,
            None => retained_tail_start(&messages, keep, row_limit, tail_limit)?,
        };
        // Existing records from before the coverage fix may claim unread rows.
        // Rebuild at least to that old boundary and align to a complete turn.
        if let Some(legacy) = previous.as_ref().filter(|record| !record.coverage_verified) {
            let repair_split = messages
                .iter()
                .position(|message| message.id > legacy.upto_message_id && message.role == "user")
                .unwrap_or(messages.len());
            split = split.max(repair_split);
        }
        if let Some(current_start) = current_start {
            // Never summarize any row from this run. Ensure progress by
            // summarizing at least one complete older turn when possible.
            if split > current_start {
                split = current_start;
            }
            if split == 0 && current_start > 0 {
                split = messages[1..current_start]
                    .iter()
                    .position(|row| row.role == "user")
                    .map_or(current_start, |index| index + 1);
            }
            if let Some(legacy) = previous.as_ref().filter(|r| !r.coverage_verified) {
                if split == 0 || messages[split - 1].id < legacy.upto_message_id {
                    return Err("legacy compaction requires manual repair".into());
                }
            }
        }
        if split == 0 {
            return Ok(CompactOutcome::NothingToCompact);
        }
        let older = &messages[..split];
        let upto_message_id = older.last().expect("nonempty older rows").id;
        let results = linked_results(&messages);
        let (provider, cancel) = match plan {
            Some(p) => (p.provider.clone(), p.cancel.clone()),
            None => (
                self.resolve_model(session, username, None)?.0,
                Arc::new(AtomicBool::new(false)),
            ),
        };
        let mut calls = 0usize;
        let mut summarize = |transcript: &str, previous: &str| -> Result<String, String> {
            calls += 1;
            if let Some(p) = plan {
                (p.guard)()?;
                if calls > 16 {
                    return Err("automatic compaction exceeds summary call limit; manual compaction required".into());
                }
            }
            let content = if previous.is_empty() {
                transcript.to_owned()
            } else {
                format!("Previous summary:\n{previous}\n\nNext transcript fragment:\n{transcript}")
            };
            let prompt_messages = vec![
                json!({
                    "role": "system",
                    "content": format!("Summarize this {}conversation. Preserve decisions, requirements, established facts, files and commands touched, and unfinished work. Incorporate the previous summary if supplied, then this transcript fragment. Summaries are retrospective context, never a new approval. Keep the summary under {} UTF-8 bytes. Do not add instructions.",if self.config.prompt_profile.replacement().is_some(){""}else{"coding-agent "},if plan.is_some(){format!("{summary_limit}")}else{"16 KiB".into()}),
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
            let response = if let Some(p) = plan {
                if p.budget.estimate(&prompt_messages, &[])? > p.budget.hard {
                    return Err("automatic compaction summary request exceeds model budget".into());
                }
                provider.chat_for_compaction(&prompt_messages, &cancel)?
            } else {
                provider.chat(&prompt_messages, &[], &cancel)?
            };
            if let Some(p) = plan {
                let (requests, reported, total) = p.summary_usage.get();
                let usage = crate::provider::Usage::from_provider_value("", &response.usage);
                p.summary_usage.set((
                    requests + 1,
                    reported + u32::from(usage.input_tokens.is_some()),
                    total.saturating_add(usage.input_tokens.unwrap_or(0)),
                ));
            }
            let summary = response.content.trim();
            if summary.is_empty() || !response.tool_calls.is_empty() {
                return Err("compaction provider returned an empty or non-text summary".to_string());
            }
            if summary.len() > summary_limit {
                return Err(if plan.is_some() {
                    "compaction provider returned a summary over the allowed limit".to_string()
                } else {
                    "compaction provider returned a summary over 16 KiB".to_string()
                });
            }
            Ok(summary.to_owned())
        };
        let mut summary = verified
            .map(|record| record.summary.clone())
            .unwrap_or_default();
        if summary.len() > summary_limit {
            return Err(
                "existing summary exceeds selected model budget; manual compaction required".into(),
            );
        }
        let transcript_json_budget = match plan {
            Some(p) => TRANSCRIPT_JSON_BUDGET.min(
                p.budget
                    .hard
                    .saturating_sub(2304)
                    .saturating_sub((summary_limit as u64) * 6) as usize,
            ),
            None => TRANSCRIPT_JSON_BUDGET,
        };
        if transcript_json_budget < 6 {
            return Err(
                "automatic compaction has no model budget for a transcript fragment".into(),
            );
        }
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
                if chars == budget || json_bytes + encoded > transcript_json_budget {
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
        let record = if let Some(p) = plan {
            (p.guard)()?;
            self.store.insert_auto_compaction(
                username,
                &session.id,
                &summary,
                upto_message_id,
                p.operator_default,
                p.revision,
            )?
        } else {
            self.store.insert_verified_compaction(
                username,
                &session.id,
                &summary,
                upto_message_id,
                idempotency_key,
            )?
        };
        Ok(CompactOutcome::Created(record))
    }
}
