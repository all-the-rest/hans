//! Durable interruption recovery for tool batches. Called under the session's
//! existing turn/compaction reservation. No execution is attempted here.

use super::Agent;
use crate::db::{Message, NewMessage, Session, Store, ToolCall, TOOL_BATCH_ID_METADATA};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const INTERRUPTED_KEY: &str = "hansInterruptedToolResult";
const UNKNOWN_OUTCOME: &str =
    "Tool call interrupted; execution outcome is unknown. It has not been retried automatically.";

pub(super) fn tool_result_metadata(assistant_id: i64, interrupted: bool) -> Value {
    json!({ (TOOL_BATCH_ID_METADATA): assistant_id, (INTERRUPTED_KEY): interrupted })
}

fn anchor(metadata: Option<&Value>) -> Option<i64> {
    metadata?.get(TOOL_BATCH_ID_METADATA)?.as_i64()
}

fn interrupted(metadata: Option<&Value>) -> bool {
    metadata
        .and_then(|m| m.get(INTERRUPTED_KEY))
        .and_then(Value::as_bool)
        == Some(true)
}

type Call = (String, String); // (id, name); never copy arguments into recovery
type ResultKey = (i64, String); // (declaring assistant row, call id)

struct LinkRow {
    id: i64,
    role: String,
    calls: Vec<Call>,
    result: Option<String>,
    anchor: Option<i64>,
    interrupted: bool,
}

impl From<&Message> for LinkRow {
    fn from(message: &Message) -> Self {
        Self {
            id: message.id,
            role: message.role.clone(),
            calls: message
                .tool_calls
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|call| (call.id.clone(), call.name.clone()))
                .collect(),
            result: message.tool_call_id.clone(),
            anchor: anchor(message.metadata.as_ref()),
            interrupted: interrupted(message.metadata.as_ref()),
        }
    }
}

#[derive(Default)]
struct Links {
    batches: BTreeMap<i64, Vec<Call>>,
    // The real result wins over a recovered unknown outcome if both exist.
    results: BTreeMap<ResultKey, (i64, bool)>,
    current: Option<i64>,
}

impl Links {
    fn add(&mut self, row: LinkRow) {
        match row.role.as_str() {
            "user" => self.current = None,
            "assistant" => {
                self.current = if row.calls.is_empty() {
                    None
                } else {
                    self.batches.insert(row.id, row.calls);
                    Some(row.id)
                };
            }
            "tool" => {
                let Some(call_id) = row.result else { return };
                let contains = |batch: i64| {
                    self.batches
                        .get(&batch)
                        .is_some_and(|calls| calls.iter().any(|(id, _)| id == &call_id))
                };
                let batch = if let Some(explicit) = row.anchor {
                    // New durable results carry their exact declaring row id.
                    // Never guess a different batch for an orphaned explicit link.
                    contains(explicit).then_some(explicit)
                } else if let Some(current) = self.current.filter(|id| contains(*id)) {
                    Some(current)
                } else {
                    // Legacy transcripts may contain a user row in the middle
                    // of a historical incomplete batch. Only associate an
                    // unanchored late result when its prior call id is unique.
                    let mut matches = self.batches.keys().copied().filter(|id| contains(*id));
                    let first = matches.next();
                    if matches.next().is_none() {
                        first
                    } else {
                        None
                    }
                };
                if let Some(batch) = batch {
                    let result = self
                        .results
                        .entry((batch, call_id))
                        .or_insert((row.id, row.interrupted));
                    if result.1 && !row.interrupted {
                        *result = (row.id, false);
                    }
                }
            }
            _ => {}
        }
    }
}

fn links(rows: impl IntoIterator<Item = LinkRow>) -> Links {
    let mut links = Links::default();
    for row in rows {
        links.add(row);
    }
    links
}

type SealedLinkRow = (i64, String, Option<String>, Option<String>, Option<String>);

impl Store {
    fn tool_recovery_checkpoint(&self, session_id: &str, owner: &str) -> Result<i64, String> {
        self.lock().query_row(
            "SELECT COALESCE(c.upto_message_id,0) FROM sessions s LEFT JOIN tool_recovery_checkpoints c ON c.session_id=s.id WHERE s.id=?1 AND s.username=?2",
            params![session_id, owner], |r| r.get(0),
        ).optional().map_err(|error| error.to_string())?.ok_or_else(|| "session not found".to_string())
    }

    fn advance_tool_recovery_checkpoint(
        &self,
        session_id: &str,
        owner: &str,
        through: i64,
    ) -> Result<(), String> {
        let changes = self.lock().execute(
            "INSERT INTO tool_recovery_checkpoints (session_id,upto_message_id)
             SELECT ?1,?3 WHERE EXISTS (SELECT 1 FROM sessions WHERE id=?1 AND username=?2)
             ON CONFLICT(session_id) DO UPDATE SET upto_message_id=MAX(upto_message_id,excluded.upto_message_id)",
            params![session_id, owner, through],
        ).map_err(|error| error.to_string())?;
        if changes == 0 {
            return Err("session not found".to_string());
        }
        Ok(())
    }

    fn tool_recovery_rows(
        &self,
        session_id: &str,
        owner: &str,
        after: i64,
    ) -> Result<Vec<LinkRow>, String> {
        // Metadata-only pages keep the shared SQLite lock bounded. Decrypt
        // outside the lock; a checkpoint avoids rescanning old turns.
        let sealed: Vec<SealedLinkRow> = {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT m.id,m.role,m.tool_calls,m.tool_call_id,m.metadata
                 FROM messages m JOIN sessions s ON s.id=m.session_id
                 WHERE m.session_id=?1 AND s.username=?2 AND m.id>?3 AND m.role IN ('user','assistant','tool')
                 ORDER BY m.id ASC LIMIT 512",
            ).map_err(|error| error.to_string())?;
            let raw = stmt
                .query_map(params![session_id, owner, after], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            raw
        };
        let mut out = Vec::with_capacity(sealed.len());
        for (id, role, calls, result, metadata) in sealed {
            let decrypted_calls = if role == "assistant" {
                match calls {
                    Some(text) => {
                        serde_json::from_str::<Vec<ToolCall>>(&self.crypto().decrypt(owner, &text)?)
                            .map_err(|_| "invalid persisted tool-call batch".to_string())?
                    }
                    None => Vec::new(),
                }
            } else {
                Vec::new()
            };
            let metadata: Option<Value> = if role == "tool" {
                metadata
                    .map(|text| {
                        serde_json::from_str(&self.crypto().decrypt(owner, &text)?)
                            .map_err(|_| "invalid persisted tool-result metadata".to_string())
                    })
                    .transpose()?
            } else {
                None
            };
            out.push(LinkRow {
                id,
                role,
                calls: decrypted_calls
                    .into_iter()
                    .map(|call| (call.id, call.name))
                    .collect(),
                result,
                anchor: anchor(metadata.as_ref()),
                interrupted: interrupted(metadata.as_ref()),
            });
        }
        Ok(out)
    }
}

impl Agent {
    /// Recover before a new provider conversation, while its reservation
    /// excludes other turns. Each insert is durable; if a later insert fails,
    /// no provider call follows, and a retry finds already recovered rows.
    pub(super) fn recover_interrupted_tool_calls(
        &self,
        session: &Session,
        username: &str,
    ) -> Result<(), String> {
        let previous = self.store.tool_recovery_checkpoint(&session.id, username)?;
        let mut through = previous;
        let mut state = Links::default();
        loop {
            let page = self
                .store
                .tool_recovery_rows(&session.id, username, through)?;
            if page.is_empty() {
                break;
            }
            for row in page {
                through = row.id;
                state.add(row);
            }
        }
        let Links {
            batches,
            mut results,
            ..
        } = state;
        for (assistant, calls) in batches {
            for (id, name) in calls {
                let key = (assistant, id.clone());
                if results.contains_key(&key) {
                    continue;
                }
                let metadata = tool_result_metadata(assistant, true);
                let result = self.store.add_message(
                    &session.id,
                    username,
                    NewMessage {
                        role: "tool",
                        content: UNKNOWN_OUTCOME,
                        tool_call_id: Some(&id),
                        name: Some(&name),
                        tool_ok: Some(false),
                        metadata: Some(&metadata),
                        ..Default::default()
                    },
                )?;
                through = through.max(result.id);
                results.insert(key, (result.id, true));
                self.publish_message_added(username, &session.id, &result);
            }
        }
        if through > previous {
            self.store
                .advance_tool_recovery_checkpoint(&session.id, username, through)?;
        }
        Ok(())
    }
}

/// Results associated with each assistant batch, including durable recovery
/// rows inserted after later user messages. Compaction uses this to ensure
/// it consumes the outcome even if a linked result falls beyond its chosen
/// physical watermark.
pub(super) fn linked_results(history: &[Message]) -> BTreeMap<i64, Vec<&Message>> {
    let links = links(history.iter().map(LinkRow::from));
    let by_id: BTreeMap<i64, &Message> = history
        .iter()
        .map(|message| (message.id, message))
        .collect();
    let mut out: BTreeMap<i64, Vec<&Message>> = BTreeMap::new();
    for ((batch, _), (id, _)) in links.results {
        if let Some(message) = by_id.get(&id) {
            out.entry(batch).or_default().push(*message);
        }
    }
    out
}

/// Retain whole user turns instead of slicing an assistant/result batch at
/// the requested row limit. If a freshly recovered result refers outside
/// the bounded fetched window, compaction must incorporate it before use.
pub(super) fn complete_history_window(
    history: &[Message],
    requested: usize,
) -> Result<&[Message], String> {
    if history.is_empty() {
        return Ok(history);
    }
    let target = history
        .len()
        .saturating_sub(requested.max(1))
        .min(history.len() - 1);
    let mut start = history[..=target]
        .iter()
        .rposition(|m| m.role == "user")
        .or_else(|| {
            history[target..]
                .iter()
                .position(|m| m.role == "user")
                .map(|offset| target + offset)
        })
        .ok_or_else(|| {
            "compaction required: latest user turn exceeds the bounded history window".to_string()
        })?;
    loop {
        let mut next = start;
        for message in &history[start..] {
            if message.role != "tool" {
                continue;
            }
            let Some(batch) = anchor(message.metadata.as_ref()) else {
                continue;
            };
            if batch >= history[start].id {
                continue;
            }
            if let Some(position) = history
                .iter()
                .position(|m| m.id == batch && m.role == "assistant")
            {
                if let Some(user) = history[..=position].iter().rposition(|m| m.role == "user") {
                    next = next.min(user);
                    continue;
                }
            }
            if interrupted(message.metadata.as_ref()) {
                return Err("compaction required: an older interrupted tool batch exceeds the bounded history window".to_string());
            }
            // A completed prior turn beyond the bounded window can be omitted
            // in its entirety, never by emitting its result as a user message.
        }
        if next == start {
            return Ok(&history[start..]);
        }
        start = next;
    }
}

/// Count only code-generated unknown-outcome markers after a summary cutoff;
/// don't move arbitrary tool output into user/system messages.
pub(super) fn older_interrupted_outcomes(history: &[Message], cutoff: i64) -> usize {
    history
        .iter()
        .filter(|message| {
            message.role == "tool"
                && interrupted(message.metadata.as_ref())
                && anchor(message.metadata.as_ref()).is_some_and(|id| id <= cutoff)
        })
        .count()
}

/// Serialize a protocol-valid sequence without rewriting stored transcript
/// order. Complete results immediately follow the assistant that declared
/// them, even for repaired legacy transcripts. Unlinked results are never
/// sent as orphan tool messages.
pub(super) fn to_provider_messages(history: &[Message]) -> Result<Vec<Value>, String> {
    to_provider_messages_indexed(history, None).map(|(messages, _)| messages)
}

/// Bind an explicitly accepted user row by its durable transcript ID, never
/// by text or position in the stored history.
pub(super) fn to_provider_messages_indexed(
    history: &[Message],
    current_id: Option<i64>,
) -> Result<(Vec<Value>, Option<usize>), String> {
    let start = history
        .iter()
        .position(|message| message.role == "user")
        .unwrap_or(0);
    let visible = &history[start..];
    let links = links(visible.iter().map(LinkRow::from));
    let by_id: BTreeMap<i64, &Message> = visible
        .iter()
        .map(|message| (message.id, message))
        .collect();
    let mut messages = Vec::new();
    let mut current = None;
    for message in visible {
        match message.role.as_str() {
            "user" => {
                if current_id == Some(message.id) {
                    current = Some(messages.len());
                }
                messages.push(json!({"role": "user", "content": message.content}));
            }
            "assistant" => {
                let calls = message.tool_calls.as_deref().unwrap_or(&[]);
                if calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": message.content}));
                    continue;
                }
                let mut unique = BTreeSet::new();
                if calls.iter().any(|call| !unique.insert(call.id.as_str())) {
                    return Err(
                        "compaction required: persisted tool batch has duplicate call IDs"
                            .to_string(),
                    );
                }
                let definitions: Vec<Value> = calls
                    .iter()
                    .map(|call| {
                        json!({
                            "id": call.id, "type": "function",
                            "function": {"name": call.name, "arguments": call.arguments.to_string()}
                        })
                    })
                    .collect();
                let content = if message.content.is_empty() {
                    Value::Null
                } else {
                    Value::String(message.content.clone())
                };
                messages.push(
                    json!({"role": "assistant", "content": content, "tool_calls": definitions}),
                );
                for call in calls {
                    let result = links
                        .results
                        .get(&(message.id, call.id.clone()))
                        .and_then(|(id, _)| by_id.get(id))
                        .ok_or_else(|| {
                            "interrupted tool batch still has an unresolved result".to_string()
                        })?;
                    messages.push(json!({
                        "role": "tool", "tool_call_id": result.tool_call_id,
                        "name": result.name, "content": result.content
                    }));
                }
            }
            _ => {} // tool results already emitted adjacent to their declarations
        }
    }
    Ok((messages, current))
}
