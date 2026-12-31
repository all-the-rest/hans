//! True incremental streaming for the remote providers (issue #52).
//!
//! OpenAI-compatible and Anthropic wire formats are read as SSE frames over
//! a blocking ureq reader with a short read timeout: the loop retries on
//! timeout while checking the turn cancellation flag and an overall
//! deadline, so `interrupt` / client disconnect lands between frames (the
//! same `aborted` error the non-streaming path returns). Other kinds
//! (`system-one`/`jev`) fall back to the non-streaming request and emit its
//! content as one text delta, exactly like the trait default.
//!
//! Ordinals are monotonic per delta kind, starting at 0: text and reasoning
//! have one counter each per call; tool-argument deltas have one counter per
//! tool call. Concatenating text deltas in ordinal order equals the final
//! `ChatResponse.content`.

use crate::config::ProviderConfig;
use crate::provider::{
    anthropic_messages_indexed, anthropic_tools, emit_full_response, normalize_tool_calls,
    ChatResponse, DeltaKind, ProviderDelta, RemoteProvider, SESSION_HEADER,
};
use crate::provider_error::{
    read_error_body_with_completion, retry_after_seconds, ProviderFailure, UpstreamError,
};
use crate::USER_AGENT;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn emit(
    on_delta: &mut dyn FnMut(&ProviderDelta),
    kind: DeltaKind,
    text: &str,
    id: Option<String>,
    tool_name: Option<String>,
    ord: &mut u64,
) {
    if text.is_empty() && kind != DeltaKind::ToolArgs {
        return;
    }
    on_delta(&ProviderDelta {
        kind,
        text: text.to_string(),
        tool_call_id: id,
        tool_name,
        ordinal: *ord,
    });
    *ord += 1;
}

struct ToolAcc {
    id: Option<String>,
    name: String,
    args: String,
}

/// Caps for upstream streaming bodies (M5): total and per-frame.
const MAX_STREAM_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_STREAM_FRAME_BYTES: usize = 1024 * 1024;
/// Cap on simultaneously accumulated OpenAI tool calls: a frame's
/// `index` is attacker-controlled and must never size an allocation.
const MAX_STREAM_TOOL_CALLS: u64 = 128;

/// POST and return the response reader. A short read timeout lets the read
/// loop poll cancellation; the overall deadline is enforced by the caller.
fn post_stream(
    url: &str,
    config: &ProviderConfig,
    headers: &[(&str, &str)],
    body: &Value,
    cancel: &AtomicBool,
    classify_native: bool,
) -> Result<(Box<dyn Read + Send>, Instant), ProviderFailure> {
    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms.max(1));
    let builder = ureq::AgentBuilder::new()
        .timeout_read(Duration::from_millis(200))
        .timeout_connect(Duration::from_millis(config.timeout_ms.clamp(1, 30_000)))
        .timeout_write(Duration::from_millis(config.timeout_ms.max(1)))
        .user_agent(USER_AGENT);
    // The classified channel describes the initial native POST only. Redirects
    // can change the method or target; never follow them and infer recovery.
    // Existing opaque callers retain their established redirect behavior.
    let agent = if classify_native {
        builder.redirects(0).build()
    } else {
        builder.build()
    };
    let mut request = agent.post(url).set("content-type", "application/json");
    for (name, value) in headers {
        request = request.set(name, value);
    }
    match request.send_string(&body.to_string()) {
        Ok(response) if classify_native && !(200..300).contains(&response.status()) => {
            let upstream = UpstreamError::from_code(response.status(), None, None);
            Err(format!("provider request failed ({})", upstream.detail()).into())
        }
        Ok(response) => Ok((response.into_reader(), deadline)),
        Err(ureq::Error::Status(status, response)) => {
            let retry_hint_present = response.header("retry-after").is_some();
            let retry_after = response.header("retry-after").and_then(retry_after_seconds);
            // The decoder can return partial bytes with a valid-looking JSON
            // prefix. Require unambiguous declared framing and observed clean
            // completion for typed recovery, not for legacy diagnostics.
            let lengths = response.all("content-length");
            let transfers = response.all("transfer-encoding");
            let encodings = response.all("content-encoding");
            let declared_length = match lengths.as_slice() {
                [length]
                    if !length.is_empty() && length.bytes().all(|byte| byte.is_ascii_digit()) =>
                {
                    length.parse::<u64>().ok()
                }
                _ => None,
            };
            // Be deliberately conservative: only one exact Content-Length
            // is suitable evidence here. The underlying HTTP decoder may
            // expose a clean EOF for incomplete chunk framing; close-delimited
            // bodies have no declared length to validate. Both remain ordinary
            // terminal diagnostics rather than typed recovery candidates.
            let framing_valid = lengths.len() == 1
                && declared_length.is_some()
                && transfers.is_empty()
                && (encodings.is_empty()
                    || matches!(encodings.as_slice(), [encoding] if encoding.eq_ignore_ascii_case("identity")));
            let body = read_error_body_with_completion(response.into_reader(), deadline, || {
                cancel.load(Ordering::Relaxed)
            });
            let body_complete = body.complete
                && framing_valid
                && declared_length.is_some_and(|length| length == body.bytes.len() as u64);
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string().into());
            }
            let upstream = UpstreamError::from_body(status, &body.bytes, retry_after);
            Err(ProviderFailure::from_native_http_rejection(
                upstream,
                retry_hint_present,
                classify_native && body_complete,
            ))
        }
        Err(_error) => Err("provider request failed".to_string().into()),
    }
}

/// Read SSE frames (`data:` lines, blank-line separated) until EOF,
/// invoking `on_frame(event_name, data)` for each complete frame.
/// Return true only if the adapter observed its terminal event.
fn read_frames(
    mut reader: Box<dyn Read + Send>,
    cancel: &AtomicBool,
    deadline: Instant,
    timeout_ms: u64,
    mut on_frame: impl FnMut(Option<&str>, &str) -> Result<bool, String>,
) -> Result<bool, String> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut total: usize = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        check_deadline(deadline, timeout_ms)?;
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                total += count;
                if total > MAX_STREAM_TOTAL_BYTES || buffer.len() + count > MAX_STREAM_FRAME_BYTES {
                    // Buffer cap applies only while no frame boundary found yet;
                    // total cap is unconditional. Check frame after extend below
                    // via buffer length when no complete frame is present.
                    if total > MAX_STREAM_TOTAL_BYTES {
                        return Err("provider request failed: response too large".to_string());
                    }
                }
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.len() > MAX_STREAM_FRAME_BYTES && take_frame(&buffer).is_none() {
                    return Err("provider request failed: response too large".to_string());
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::TimedOut
                    || error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                check_deadline(deadline, timeout_ms)?;
                continue;
            }
            Err(_error) => return Err("provider request failed".to_string()),
        }
        while let Some((frame, rest)) = take_frame(&buffer) {
            if frame.len() > MAX_STREAM_FRAME_BYTES {
                return Err("provider request failed: response too large".to_string());
            }
            buffer = rest;
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            let text = String::from_utf8_lossy(&frame).into_owned();
            let (mut event, mut data) = (None, String::new());
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("data:") {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(value.strip_prefix(' ').unwrap_or(value));
                } else if let Some(value) = line.strip_prefix("event:") {
                    event = Some(value.trim());
                }
            }
            if data.is_empty() && event.is_none() {
                continue;
            }
            check_deadline(deadline, timeout_ms)?;
            if !on_frame(event, &data)? {
                return Ok(true);
            }
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("aborted".to_string());
    }
    check_deadline(deadline, timeout_ms)?;
    // A trailing unfinished SSE event is not a semantic end marker.
    Ok(false)
}

fn check_deadline(deadline: Instant, timeout_ms: u64) -> Result<(), String> {
    if Instant::now() >= deadline {
        return Err(format!(
            "provider request failed: timed out after {timeout_ms} ms"
        ));
    }
    Ok(())
}

fn take_frame(buffer: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let crlf = buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| (at, 4));
    let lf = buffer
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|at| (at, 2));
    match (crlf, lf) {
        (Some((a, n)), Some((b, m))) => {
            let (at, sep) = if a + n <= b + m { (a, n) } else { (b, m) };
            Some((buffer[..at].to_vec(), buffer[at + sep..].to_vec()))
        }
        (Some((at, sep)), None) | (None, Some((at, sep))) => {
            Some((buffer[..at].to_vec(), buffer[at + sep..].to_vec()))
        }
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_openai(
    config: &ProviderConfig,
    url: &str,
    headers: &[(&str, &str)],
    mut body: Value,
    cancel: &AtomicBool,
    on_delta: &mut dyn FnMut(&ProviderDelta),
    classify_native: bool,
    require_summary_stop: bool,
) -> Result<ChatResponse, ProviderFailure> {
    body["stream"] = json!(true);
    body["stream_options"] = json!({"include_usage": true});
    let (reader, deadline) = post_stream(url, config, headers, &body, cancel, classify_native)?;
    let (mut content, mut usage) = (String::new(), Value::Null);
    let (mut text_ord, mut reason_ord) = (0u64, 0u64);
    let mut calls: Vec<ToolAcc> = Vec::new();
    let mut tool_ords: HashMap<String, u64> = HashMap::new();
    let mut finish_reason = false;
    let mut summary_stop = false;
    let finished = read_frames(
        reader,
        cancel,
        deadline,
        config.timeout_ms,
        |_event, data| {
            let data = data.trim();
            if data == "[DONE]" {
                return Ok(false);
            }
            let payload = serde_json::from_str::<Value>(data)
                .map_err(|_| "provider returned invalid stream JSON".to_string())?;
            if payload.get("error").is_some_and(|error| !error.is_null()) {
                return Err("provider stream error".to_string());
            }
            if require_summary_stop {
                if let Some(choices) = payload.get("choices").and_then(Value::as_array) {
                    if choices.len() > 1 {
                        return Err("compaction provider returned multiple summary choices".into());
                    }
                    if let Some(choice) = choices.first() {
                        if let Some(delta) = choice.get("delta") {
                            if delta.get("tool_calls").is_some_and(|calls| {
                                !calls.is_null() && calls.as_array().is_none_or(|a| !a.is_empty())
                            }) || delta
                                .get("function_call")
                                .is_some_and(|call| !call.is_null())
                            {
                                return Err("compaction provider returned a tool fragment".into());
                            }
                            if summary_stop
                                && delta.as_object().is_none_or(|object| !object.is_empty())
                            {
                                return Err(
                                    "compaction provider sent deltas after summary completion"
                                        .into(),
                                );
                            }
                        }
                    }
                }
            }
            // Some compatible gateways omit [DONE] but explicitly signal a
            // terminal finish_reason, followed by EOF. An arbitrary EOF is not
            // a completed model step.
            if let Some(reason) = payload
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|choices| choices.first())
                .and_then(|choice| choice.get("finish_reason"))
                .and_then(Value::as_str)
            {
                if matches!(
                    reason,
                    "stop" | "length" | "tool_calls" | "function_call" | "content_filter"
                ) {
                    finish_reason = true;
                }
                if require_summary_stop {
                    if reason != "stop" {
                        return Err("compaction provider did not complete text summary".into());
                    }
                    summary_stop = true;
                }
            }
            if let Some(value) = payload.get("usage").filter(|v| !v.is_null()) {
                usage = value.clone();
            }
            let Some(delta) = payload
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("delta"))
            else {
                return Ok(true);
            };
            if let Some(text) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                content.push_str(text);
                emit(on_delta, DeltaKind::Text, text, None, None, &mut text_ord);
            }
            let reasoning = delta
                .get("reasoning_content")
                .and_then(Value::as_str)
                .or_else(|| delta.get("reasoning").and_then(Value::as_str));
            if let Some(text) = reasoning.filter(|s| !s.is_empty()) {
                emit(
                    on_delta,
                    DeltaKind::Reasoning,
                    text,
                    None,
                    None,
                    &mut reason_ord,
                );
            }
            if let Some(deltas) = delta.get("tool_calls").and_then(Value::as_array) {
                for (pos, entry) in deltas.iter().enumerate() {
                    let index = entry
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(pos as u64);
                    if index >= MAX_STREAM_TOOL_CALLS {
                        return Err(
                            "provider request failed: tool call index out of range".to_string()
                        );
                    }
                    let index = index as usize;
                    while calls.len() <= index {
                        calls.push(ToolAcc {
                            id: None,
                            name: String::new(),
                            args: String::new(),
                        });
                    }
                    let call = &mut calls[index];
                    if let Some(id) = entry.get("id").and_then(Value::as_str) {
                        if !id.is_empty() {
                            call.id = Some(id.to_string());
                        }
                    }
                    let function = entry.get("function");
                    if let Some(name) = function.and_then(|f| f.get("name")).and_then(Value::as_str)
                    {
                        if !name.is_empty() {
                            call.name = name.to_string();
                        }
                    }
                    if let Some(args) = function
                        .and_then(|f| f.get("arguments"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        call.args.push_str(args);
                        let id = call.id.clone().unwrap_or_else(|| format!("tc_{index}"));
                        let name = (!call.name.is_empty()).then(|| call.name.clone());
                        let ord = tool_ords.entry(id.clone()).or_insert(0);
                        emit(on_delta, DeltaKind::ToolArgs, args, Some(id), name, ord);
                    }
                }
            }
            Ok(true)
        },
    )?;
    if require_summary_stop && !summary_stop {
        return Err(
            "compaction provider did not confirm text summary completion"
                .to_string()
                .into(),
        );
    }
    if !finished && !finish_reason {
        return Err("provider stream ended before completion".to_string().into());
    }
    let raw_calls: Vec<Value> = calls.iter().filter(|c| !c.name.is_empty()).map(|c| {
        json!({"id": c.id.clone().unwrap_or_default(), "function": {"name": c.name, "arguments": c.args}})
    }).collect();
    Ok(ChatResponse {
        content,
        tool_calls: normalize_tool_calls(Some(&Value::Array(raw_calls))),
        usage,
    })
}

#[allow(clippy::too_many_arguments)]
fn stream_anthropic(
    config: &ProviderConfig,
    url: &str,
    headers: &[(&str, &str)],
    mut body: Value,
    cancel: &AtomicBool,
    on_delta: &mut dyn FnMut(&ProviderDelta),
    classify_native: bool,
    require_summary_stop: bool,
) -> Result<ChatResponse, ProviderFailure> {
    body["stream"] = json!(true);
    let (reader, deadline) = post_stream(url, config, headers, &body, cancel, classify_native)?;
    let (mut content, mut usage) = (String::new(), Map::new());
    let (mut text_ord, mut reason_ord) = (0u64, 0u64);
    let mut calls: HashMap<u64, ToolAcc> = HashMap::new();
    let mut tool_ords: HashMap<String, u64> = HashMap::new();
    let mut summary_stop = false;
    let finished = read_frames(
        reader,
        cancel,
        deadline,
        config.timeout_ms,
        |event, data| {
            let payload = serde_json::from_str::<Value>(data.trim())
                .map_err(|_| "provider returned invalid stream JSON".to_string())?;
            let kind = payload
                .get("type")
                .and_then(Value::as_str)
                .or(event)
                .unwrap_or("");
            if require_summary_stop
                && summary_stop
                && matches!(kind, "content_block_start" | "content_block_delta")
            {
                return Err("compaction provider sent deltas after summary completion".into());
            }
            match kind {
                "error" => return Err("provider stream error".to_string()),
                "message_stop" => return Ok(false),
                "message_start" => merge_usage(
                    &mut usage,
                    payload.get("message").and_then(|m| m.get("usage")),
                ),
                "message_delta" => {
                    if let Some(reason) = payload
                        .get("delta")
                        .and_then(|d| d.get("stop_reason"))
                        .and_then(Value::as_str)
                    {
                        if require_summary_stop {
                            if reason != "end_turn" {
                                return Err(
                                    "compaction provider did not complete text summary".into()
                                );
                            }
                            summary_stop = true;
                        }
                    }
                    merge_usage(&mut usage, payload.get("usage"));
                }
                "content_block_start" => {
                    let index = payload.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let block = payload.get("content_block").cloned().unwrap_or(Value::Null);
                    if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                        if require_summary_stop {
                            return Err("compaction provider returned a tool fragment".into());
                        }
                        // The streamed `input` at block start is an empty object;
                        // the real JSON arrives via input_json_delta fragments.
                        calls.insert(
                            index,
                            ToolAcc {
                                id: block.get("id").and_then(Value::as_str).map(str::to_string),
                                name: block
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                args: String::new(),
                            },
                        );
                    }
                }
                "content_block_delta" => {
                    let index = payload.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let delta = payload.get("delta").cloned().unwrap_or(Value::Null);
                    match delta.get("type").and_then(Value::as_str).unwrap_or("") {
                        "text_delta" => {
                            let text = delta.get("text").and_then(Value::as_str).unwrap_or("");
                            content.push_str(text);
                            emit(on_delta, DeltaKind::Text, text, None, None, &mut text_ord);
                        }
                        "thinking_delta" => {
                            let text = delta.get("thinking").and_then(Value::as_str).unwrap_or("");
                            emit(
                                on_delta,
                                DeltaKind::Reasoning,
                                text,
                                None,
                                None,
                                &mut reason_ord,
                            );
                        }
                        "input_json_delta" => {
                            if require_summary_stop {
                                return Err("compaction provider returned a tool fragment".into());
                            }
                            let fragment = delta
                                .get("partial_json")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let entry = calls.entry(index).or_insert_with(|| ToolAcc {
                                id: None,
                                name: String::new(),
                                args: String::new(),
                            });
                            entry.args.push_str(fragment);
                            let id = entry.id.clone().unwrap_or_else(|| format!("tc_{index}"));
                            let name = (!entry.name.is_empty()).then(|| entry.name.clone());
                            let ord = tool_ords.entry(id.clone()).or_insert(0);
                            emit(on_delta, DeltaKind::ToolArgs, fragment, Some(id), name, ord);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            Ok(true)
        },
    )?;
    if require_summary_stop && !summary_stop {
        return Err(
            "compaction provider did not confirm text summary completion"
                .to_string()
                .into(),
        );
    }
    if !finished {
        return Err("provider stream ended before completion".to_string().into());
    }
    let mut ordered: Vec<(u64, ToolAcc)> = calls.into_iter().collect();
    ordered.sort_by_key(|(index, _)| *index);
    let raw_calls: Vec<Value> = ordered.into_iter()
        .map(|(_, c)| json!({"id": c.id.clone().unwrap_or_default(), "function": {"name": c.name, "arguments": c.args}}))
        .collect();
    Ok(ChatResponse {
        content,
        tool_calls: normalize_tool_calls(Some(&Value::Array(raw_calls))),
        usage: if usage.is_empty() {
            Value::Null
        } else {
            Value::Object(usage)
        },
    })
}

fn merge_usage(into: &mut Map<String, Value>, from: Option<&Value>) {
    if let Some(object) = from.and_then(Value::as_object) {
        for (key, value) in object {
            into.insert(key.clone(), value.clone());
        }
    }
}

impl RemoteProvider {
    /// Streaming entry point dispatched from the `Provider` impl in
    /// `provider.rs`. `session_key` is set only for chat turns (issue #146);
    /// decision and embedding calls pass `None`.
    pub fn chat_stream_impl(
        &self,
        session_key: Option<&str>,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        self.chat_stream_impl_classified(session_key, messages, tools, cancel, on_delta, false)
            .map_err(|error| error.to_string())
    }

    pub(crate) fn chat_stream_impl_classified(
        &self,
        session_key: Option<&str>,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
        classify_native: bool,
    ) -> Result<ChatResponse, ProviderFailure> {
        self.chat_stream_impl_selected(
            session_key,
            messages,
            tools,
            cancel,
            on_delta,
            classify_native,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn chat_stream_impl_selected(
        &self,
        session_key: Option<&str>,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
        classify_native: bool,
        vision: Option<&crate::provider::NativeVisionInput<'_>>,
    ) -> Result<ChatResponse, ProviderFailure> {
        let config = self.config();
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string().into());
        }
        let base = config.base_url.as_deref().unwrap_or("");
        let key = config.api_key.clone().unwrap_or_default();
        let auth = format!("Bearer {key}");
        let session_header = session_key.map(|key| (SESSION_HEADER, key));
        match config.kind.as_str() {
            "anthropic" => {
                let root = if base.is_empty() {
                    "https://api.anthropic.com"
                } else {
                    base
                };
                let (system, converted, current) =
                    anthropic_messages_indexed(messages, vision.map(|vision| vision.current));
                let mut body = json!({"model": config.model, "max_tokens": config.max_tokens.unwrap_or(4096), "messages": converted});
                if let Some(system) = system {
                    body["system"] = json!(system);
                }
                let definitions = anthropic_tools(tools);
                if !definitions.is_empty() {
                    body["tools"] = Value::Array(definitions);
                }
                if let Some(vision) = vision {
                    body["stream"] = json!(true);
                    body = vision
                        .assets
                        .project_native(
                            crate::provider_vision_wire::WireFormat::Anthropic,
                            body,
                            current
                                .ok_or_else(|| "current vision message unavailable".to_string())?,
                        )
                        .map_err(ProviderFailure::from)?;
                }
                let url = format!("{}/v1/messages", root.trim_end_matches('/'));
                let mut headers = vec![
                    ("x-api-key", key.as_str()),
                    ("anthropic-version", "2023-06-01"),
                ];
                headers.extend(session_header);
                stream_anthropic(
                    config,
                    &url,
                    &headers,
                    body,
                    cancel,
                    on_delta,
                    classify_native,
                    classify_native && session_key.is_none(),
                )
            }
            "openai" => {
                let mut body = json!({"model": config.model, "messages": messages, "temperature": config.temperature});
                if !tools.is_empty() {
                    body["tools"] = Value::Array(tools.to_vec());
                    body["tool_choice"] = json!("auto");
                }
                if let Some(max_tokens) = config.max_tokens {
                    body["max_tokens"] = json!(max_tokens);
                }
                if let Some(vision) = vision {
                    body["stream"] = json!(true);
                    body["stream_options"] = json!({"include_usage":true});
                    body = vision
                        .assets
                        .project_native(
                            crate::provider_vision_wire::WireFormat::OpenAi,
                            body,
                            vision.current,
                        )
                        .map_err(ProviderFailure::from)?;
                }
                let url = format!("{}/chat/completions", base.trim_end_matches('/'));
                let mut headers = vec![("authorization", auth.as_str())];
                headers.extend(session_header);
                stream_openai(
                    config,
                    &url,
                    &headers,
                    body,
                    cancel,
                    on_delta,
                    classify_native,
                    classify_native && session_key.is_none(),
                )
            }
            _ => {
                if vision.is_some() {
                    return Err("selected provider does not support image input"
                        .to_string()
                        .into());
                }
                let response = self.chat_with(session_key, messages, tools, cancel)?;
                emit_full_response(&response, on_delta);
                Ok(response)
            }
        }
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    /// Reader never returns TimedOut, just periodic SSE heartbeats.
    struct Heartbeats(u8);

    impl Read for Heartbeats {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Ok(0);
            }
            self.0 -= 1;
            std::thread::sleep(Duration::from_millis(10));
            let beat = b": keepalive\n\n";
            buf[..beat.len()].copy_from_slice(beat);
            Ok(beat.len())
        }
    }

    #[test]
    fn active_heartbeats_do_not_extend_deadline() {
        let deadline = Instant::now() + Duration::from_millis(40);
        let result = read_frames(
            Box::new(Heartbeats(30)),
            &AtomicBool::new(false),
            deadline,
            40,
            |_, _| Ok(true),
        );
        assert!(result.unwrap_err().contains("timed out"));
    }

    #[test]
    fn expired_request_budget_is_not_reset_for_body() {
        let result = read_frames(
            Box::new(std::io::Cursor::new(b"data: [DONE]\n\n")),
            &AtomicBool::new(false),
            Instant::now() - Duration::from_millis(1),
            100,
            |_, _| Ok(false),
        );
        assert!(result.unwrap_err().contains("timed out"));
    }
}
