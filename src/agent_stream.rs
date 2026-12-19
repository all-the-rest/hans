//! One streaming provider step (extracted from `agent.rs`, ratchet): inserts
//! the invisible `assistant_draft` placeholder, forwards provider deltas as
//! turn events, then finalises the row in place on success or deletes it on
//! error/cancel so no partial assistant row ever remains.

use crate::db::{Message, NewMessage, Session, Store, ToolCall};
use crate::provider::{ChatResponse, DeltaKind, Provider, ProviderDelta, Usage};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Whether one tool-argument delta may be streamed. `mcp_config_propose`
/// arguments may carry a credential in a documented-but-invalid value, so its
/// deltas are never streamed. While it is offered, a delta that does not name
/// its tool yet fails closed instead of guessing; once a tool named a call id,
/// later unnamed fragments of that call inherit the decision.
pub(crate) fn stream_tool_args(
    proposal_offered: bool,
    tool_names: &mut HashMap<String, String>,
    delta: &ProviderDelta,
) -> bool {
    let key = delta.tool_call_id.clone().unwrap_or_default();
    if let Some(name) = &delta.tool_name {
        tool_names.insert(key.clone(), name.clone());
    }
    let known = delta
        .tool_name
        .as_deref()
        .or_else(|| tool_names.get(&key).map(String::as_str));
    match known {
        Some("mcp_config_propose") => false,
        None if proposal_offered => false,
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_step(
    store: &Store,
    provider: &Arc<dyn Provider>,
    session: &Session,
    username: &str,
    messages: &[Value],
    tools: &[Value],
    cancel: &Arc<AtomicBool>,
    effective_model: Option<&str>,
    emit: &mut dyn FnMut(&Value) -> bool,
) -> Result<(Message, Vec<ToolCall>), String> {
    let draft_meta = json!({"streaming": true, "model": effective_model});
    let draft = store.add_message(
        &session.id,
        username,
        NewMessage {
            role: "assistant_draft",
            content: "",
            metadata: Some(&draft_meta),
            model: effective_model,
            ..Default::default()
        },
    )?;
    let draft_id = draft.id.to_string();
    let draft_id_num = draft.id;
    let (result, disconnected) = {
        let mut disconnected = false;
        let cancel_flag = cancel.clone();
        let session_id = session.id.clone();
        // Argument deltas are raw provider fragments, so they cannot be
        // filtered after the fact. `mcp_config_propose` arguments may carry a
        // credential in a documented-but-invalid value; its deltas are never
        // streamed. When the tool is offered but a delta does not name its
        // tool yet, drop it (fail closed) rather than guess.
        let proposal_offered = tools.iter().any(|definition| {
            definition["function"]["name"].as_str() == Some("mcp_config_propose")
        });
        let mut tool_names: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut on_delta = |delta: &ProviderDelta| {
            if disconnected {
                return;
            }
            let event = match delta.kind {
                DeltaKind::Text => json!({
                    "type": "text_delta", "sessionId": session_id,
                    "messageId": draft_id_num, "partId": "p0",
                    "ordinal": delta.ordinal, "delta": delta.text,
                }),
                DeltaKind::Reasoning => json!({
                    "type": "reasoning_delta", "sessionId": session_id,
                    "messageId": draft_id_num, "partId": "p0",
                    "ordinal": delta.ordinal, "delta": delta.text,
                }),
                DeltaKind::ToolArgs => {
                    if !stream_tool_args(proposal_offered, &mut tool_names, delta) {
                        return;
                    }
                    json!({
                        "type": "tool_args_delta", "sessionId": session_id,
                        "messageId": draft_id_num,
                        "toolCallId": delta.tool_call_id,
                        "ordinal": delta.ordinal, "delta": delta.text,
                    })
                }
            };
            if !emit(&event) {
                disconnected = true;
                cancel_flag.store(true, Ordering::Relaxed);
            }
        };
        let result = provider.chat_for_session(
            session.id.as_str(),
            username,
            messages,
            tools,
            cancel,
            &mut on_delta,
        );
        (result, disconnected)
    };
    let response: ChatResponse = match result {
        Ok(response) => response,
        Err(error) => {
            let _ = store.delete_message(&draft_id, username);
            return Err(format!(
                "{}provider:{error}",
                crate::agent_events::PROVIDER_ERR_PREFIX
            ));
        }
    };
    if disconnected {
        let _ = store.delete_message(&draft_id, username);
        return Err("client disconnected".to_string());
    }
    if cancel.load(Ordering::Relaxed) {
        let _ = store.delete_message(&draft_id, username);
        return Err("aborted".to_string());
    }
    let calls = response.tool_calls;
    let usage = Usage::from_provider_value("", &response.usage);
    let usage_json = if usage.is_empty() {
        None
    } else {
        Some(usage.to_json())
    };
    // Persist a display copy: a credential smuggled into an mcp_config_propose
    // unknown field must not survive in the transcript. Dispatch still uses
    // the raw `calls` returned below, so the tool can reject it.
    let calls_json = if calls.is_empty() {
        None
    } else {
        let display: Vec<Value> = calls
            .iter()
            .map(|call| {
                json!({
                    "id": call.id,
                    "name": call.name,
                    "arguments": crate::mcp_proposals::echo_arguments(&call.name, &call.arguments),
                })
            })
            .collect();
        Some(Value::Array(display))
    };
    let assistant = store
        .finalise_message(
            &draft_id,
            username,
            &response.content,
            calls_json.as_ref(),
            usage_json.as_ref(),
            effective_model,
        )?
        .ok_or_else(|| "assistant draft vanished".to_string())?;
    Ok((assistant, calls))
}
