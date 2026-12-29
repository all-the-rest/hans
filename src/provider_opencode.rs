//! OpenCode connector (issue #50): Hans talks to an operator-run
//! `opencode serve` HTTP Server-API. Hans never starts or discovers an
//! OpenCode binary; the connector is active only when a provider of kind
//! `"opencode"` is explicitly configured.
//!
//! Wire contract used here (see `docs/opencode-connector.md`):
//! - `GET  {base}/version` → `{"version": "..."}` (status probe only)
//! - `POST {base}/session` `{"title":"hans"}` → `{"id": "..."}`
//! - `POST {base}/session/{id}/message`
//!   `{"parts":[{"type":"text","text":...}],"model":"<configured model>"}`
//!   → either a JSON assistant message
//!   `{info:{...}, parts:[{type:"text"|"reasoning"|"tool", ...}], usage?}`
//!   or an SSE `text/event-stream` of `data:` frames with
//!   `{"type":"text.delta"|"reasoning.delta"|"tool.args"|"tool.call"|"usage"|"done", ...}`
//!   plus `[DONE]` terminators.
//! - `POST {base}/session/{id}/abort` (best-effort, on cancellation)
//!
//! OpenCode owns its own tool loop outside the Hans sandbox. Tool progress
//! from OpenCode is surfaced to Hans only as streaming deltas for visibility;
//! Hans never dispatches OpenCode tool calls (no double execution). Errors
//! are sanitized to fixed messages plus an HTTP status, a classified upstream
//! code and a retry hint — the configured base URL and apiKey never appear in
//! an error string.

use crate::config::ProviderConfig;
use crate::provider::{ChatResponse, DeltaKind, Provider, ProviderDelta, Usage, SESSION_HEADER};
use crate::provider_error::{
    read_error_body_cancellable, read_error_body_until, retry_after_seconds, UpstreamError,
};
use crate::USER_AGENT;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_PROMPT_BYTES: usize = 128 * 1024;
const FIXED_FAIL: &str = "opencode connector request failed";
/// Caps for connector response bodies (total / single SSE frame).
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Last observed reachability per base URL (in-memory only; never returned
/// with the URL itself). Lets `/api/me` report cached status without probing.
fn status_cache() -> &'static Mutex<HashMap<String, Value>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_status(base_url: &str, status: Value) {
    let mut cache = status_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.insert(base_url.to_string(), status);
}

/// Cached probe/handshake status for a base URL, if any was observed.
pub fn cached_status(base_url: &str) -> Option<Value> {
    status_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(base_url)
        .cloned()
}

fn bounded_version(value: &Value) -> Option<String> {
    let text = value
        .get("version")
        .or_else(|| value.get("Version"))
        .and_then(Value::as_str)
        .or_else(|| value.as_str())?;
    let cleaned: String = text.chars().take(64).collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

struct CallError {
    upstream: Option<UpstreamError>,
    message: String,
}

impl CallError {
    fn sanitized(&self) -> String {
        match &self.upstream {
            Some(upstream) => format!("{FIXED_FAIL} ({})", upstream.detail()),
            None => self.message.clone(),
        }
    }
    fn from_response(response: &CallResponse) -> Self {
        Self {
            upstream: response.upstream.clone(),
            message: FIXED_FAIL.to_string(),
        }
    }
    fn fixed() -> Self {
        Self {
            upstream: None,
            message: FIXED_FAIL.to_string(),
        }
    }
}

struct CallResponse {
    status: u16,
    content_type: String,
    reader: Box<dyn Read + Send>,
    /// Sanitized upstream failure for non-2xx responses.
    upstream: Option<UpstreamError>,
}

fn effective_timeout_ms(config: &ProviderConfig, timeout_cap_ms: Option<u64>) -> u64 {
    timeout_cap_ms
        .unwrap_or(config.timeout_ms)
        .min(config.timeout_ms.max(1))
        .max(1)
}

fn agent_for(config: &ProviderConfig, timeout_cap_ms: Option<u64>) -> ureq::Agent {
    let timeout = effective_timeout_ms(config, timeout_cap_ms);
    ureq::AgentBuilder::new()
        .timeout_read(Duration::from_millis(200))
        .timeout_connect(Duration::from_millis(timeout.clamp(1, 30_000)))
        .timeout(Duration::from_millis(timeout.max(200)))
        .user_agent(USER_AGENT)
        .build()
}

fn auth_headers<'a>(
    config: &'a ProviderConfig,
    owned: &'a mut Option<String>,
) -> Vec<(&'a str, &'a str)> {
    match config.api_key.as_deref().filter(|key| !key.is_empty()) {
        Some(key) => {
            *owned = Some(format!("Bearer {key}"));
            vec![("authorization", owned.as_deref().unwrap_or(""))]
        }
        None => Vec::new(),
    }
}

/// One HTTP call. Non-2xx statuses are returned as `status` on the Ok path
/// when a body was readable, so callers can react (session recreate); the
/// body text is drained but never surfaced in errors.
fn call(
    method: &str,
    url: &str,
    config: &ProviderConfig,
    body: Option<&Value>,
    timeout_cap_ms: Option<u64>,
    session_key: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<CallResponse, CallError> {
    let deadline =
        Instant::now() + Duration::from_millis(effective_timeout_ms(config, timeout_cap_ms));
    let agent = agent_for(config, timeout_cap_ms);
    let mut owned: Option<String> = None;
    let headers = auth_headers(config, &mut owned);
    let mut request = match method {
        "GET" => agent.get(url),
        _ => agent.post(url),
    };
    if body.is_some() {
        request = request.set("content-type", "application/json");
    }
    for (name, value) in &headers {
        request = request.set(name, value);
    }
    if let Some(session_key) = session_key {
        request = request.set(SESSION_HEADER, session_key);
    }
    let outcome = if let Some(body) = body {
        request.send_string(&body.to_string())
    } else {
        request.call()
    };
    match outcome {
        Ok(response) => {
            let status = response.status();
            let content_type = response
                .header("content-type")
                .unwrap_or("")
                .to_ascii_lowercase();
            Ok(CallResponse {
                status,
                content_type,
                reader: response.into_reader(),
                upstream: None,
            })
        }
        Err(ureq::Error::Status(status, response)) => {
            let content_type = response
                .header("content-type")
                .unwrap_or("")
                .to_ascii_lowercase();
            let retry_after = response.header("retry-after").and_then(retry_after_seconds);
            let body = match cancel {
                // A blocking socket read cannot be interrupted in place, so
                // the cancellable path reads on a detached thread and polls.
                Some(flag) => {
                    match read_error_body_cancellable(response.into_reader(), deadline, || {
                        flag.load(Ordering::Relaxed)
                    }) {
                        Some(body) => body,
                        None => {
                            return Err(CallError {
                                upstream: None,
                                message: "aborted".to_string(),
                            })
                        }
                    }
                }
                None => read_error_body_until(response.into_reader(), deadline, || false),
            };
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(CallError {
                    upstream: None,
                    message: "aborted".to_string(),
                });
            }
            let upstream = UpstreamError::from_body(status, &body, retry_after);
            Ok(CallResponse {
                status,
                content_type,
                reader: Box::new(std::io::empty()),
                upstream: Some(upstream),
            })
        }
        Err(_) => Err(CallError::fixed()),
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

/// Read a whole body honouring cancellation and the overall deadline.
fn read_all(
    mut reader: Box<dyn Read + Send>,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<Vec<u8>, CallError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CallError {
                upstream: None,
                message: "aborted".to_string(),
            });
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(count) => {
                if out.len() + count > MAX_BODY_BYTES {
                    return Err(CallError::fixed());
                }
                out.extend_from_slice(&chunk[..count]);
            }
            Err(error) if is_timeout(&error) => {
                if Instant::now() > deadline {
                    return Err(CallError::fixed());
                }
                continue;
            }
            Err(_) => return Err(CallError::fixed()),
        }
    }
}

fn truncate_prompt(text: &str) -> String {
    if text.len() <= MAX_PROMPT_BYTES {
        return text.to_string();
    }
    let mut end = MAX_PROMPT_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Latest-user prompt: every system message plus the last user message,
/// bounded to 128 KiB. OpenCode runs its own agent loop and session history,
/// so Hans sends one prompt text per turn.
fn prompt_text(messages: &[Value]) -> String {
    let mut system = String::new();
    let mut last_user: Option<String> = None;
    let mut last_any: Option<String> = None;
    for message in messages {
        let role = message.get("role").and_then(Value::as_str).unwrap_or("");
        let content = match message.get("content") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        match role {
            "system" => {
                if !system.is_empty() {
                    system.push('\n');
                }
                system.push_str(&content);
            }
            "user" => {
                last_user = Some(content.clone());
                last_any = Some(content);
            }
            _ => {
                if !content.is_empty() {
                    last_any = Some(content);
                }
            }
        }
    }
    let body = last_user.or(last_any).unwrap_or_default();
    let joined = if system.is_empty() {
        body
    } else if body.is_empty() {
        system
    } else {
        format!("{system}\n\n{body}")
    };
    truncate_prompt(&joined)
}

fn session_id_from(payload: &Value) -> Option<String> {
    let direct = payload
        .get("id")
        .or_else(|| payload.get("sessionID"))
        .or_else(|| payload.get("sessionId"));
    if let Some(id) = direct.and_then(Value::as_str).filter(|id| !id.is_empty()) {
        return Some(id.to_string());
    }
    for key in ["session", "data", "info"] {
        if let Some(id) = payload
            .get(key)
            .and_then(|nested| nested.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            return Some(id.to_string());
        }
    }
    None
}

fn parts_from(payload: &Value) -> Vec<Value> {
    for key in ["parts", "content"] {
        if let Some(parts) = payload.get(key).and_then(Value::as_array) {
            return parts.clone();
        }
    }
    for key in ["info", "message", "data"] {
        if let Some(nested) = payload.get(key) {
            let parts = parts_from(nested);
            if !parts.is_empty() {
                return parts;
            }
        }
    }
    Vec::new()
}

fn usage_from(payload: &Value) -> Value {
    let candidate = payload
        .get("usage")
        .or_else(|| payload.get("info").and_then(|info| info.get("usage")))
        .or_else(|| {
            payload
                .get("message")
                .and_then(|message| message.get("usage"))
        });
    match candidate {
        Some(value) if value.is_object() => {
            let usage = Usage::from_provider_value("opencode", value);
            if usage.is_empty() {
                Value::Null
            } else {
                usage.to_json()
            }
        }
        _ => Value::Null,
    }
}

fn part_text(part: &Value, keys: &[&str]) -> String {
    for key in keys {
        match part.get(*key) {
            Some(Value::String(text)) => return text.clone(),
            Some(Value::Object(_)) | Some(Value::Array(_)) => {
                return part.get(*key).map(Value::to_string).unwrap_or_default()
            }
            _ => {}
        }
    }
    String::new()
}

/// The tool name carried by an OpenCode part or frame, if any. OpenCode names
/// the tool it executed on the part (`tool`), with `name`/`toolName` as the
/// tolerant variants; keeping it on the delta lets the turn filter argument
/// progress by tool instead of failing closed for every tool.
fn tool_name(part: &Value) -> Option<String> {
    for key in ["tool", "name", "toolName"] {
        if let Some(name) = part.get(key).and_then(Value::as_str) {
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

struct Accumulator {
    content: String,
    usage: Value,
    text_ord: u64,
    reason_ord: u64,
    tool_ords: HashMap<String, u64>,
}

impl Accumulator {
    fn new() -> Self {
        Self {
            content: String::new(),
            usage: Value::Null,
            text_ord: 0,
            reason_ord: 0,
            tool_ords: HashMap::new(),
        }
    }

    fn emit(
        &mut self,
        on_delta: &mut dyn FnMut(&ProviderDelta),
        kind: DeltaKind,
        text: &str,
        tool_call_id: Option<String>,
        tool_name: Option<String>,
    ) {
        let ord = match kind {
            DeltaKind::Text => {
                if text.is_empty() {
                    return;
                }
                self.content.push_str(text);
                let ord = self.text_ord;
                self.text_ord += 1;
                ord
            }
            DeltaKind::Reasoning => {
                if text.is_empty() {
                    return;
                }
                let ord = self.reason_ord;
                self.reason_ord += 1;
                ord
            }
            DeltaKind::ToolArgs => {
                let key = tool_call_id.clone().unwrap_or_default();
                let ord = self.tool_ords.entry(key).or_insert(0);
                let value = *ord;
                *ord += 1;
                value
            }
        };
        on_delta(&ProviderDelta {
            kind,
            text: text.to_string(),
            tool_call_id,
            tool_name,
            ordinal: ord,
        });
    }

    fn apply_json_payload(&mut self, payload: &Value, on_delta: &mut dyn FnMut(&ProviderDelta)) {
        let usage = usage_from(payload);
        if usage != Value::Null {
            self.usage = usage;
        }
        for part in parts_from(payload) {
            match part.get("type").and_then(Value::as_str).unwrap_or("") {
                "text" => {
                    let text = part_text(&part, &["text", "content"]);
                    self.emit(on_delta, DeltaKind::Text, &text, None, None);
                }
                "reasoning" => {
                    let text = part_text(&part, &["text", "content", "reasoning"]);
                    self.emit(on_delta, DeltaKind::Reasoning, &text, None, None);
                }
                "tool" | "tool-call" | "tool_call" => {
                    let text = part_text(&part, &["args", "arguments", "input", "state"]);
                    let id = part
                        .get("id")
                        .or_else(|| part.get("callID"))
                        .or_else(|| part.get("toolCallId"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    // OpenCode executed (or is executing) this tool itself;
                    // Hans surfaces progress only and never re-dispatches it.
                    // The part names the tool, so argument deltas stay
                    // attributable (and can be filtered by name).
                    self.emit(on_delta, DeltaKind::ToolArgs, &text, id, tool_name(&part));
                }
                _ => {}
            }
        }
    }

    /// One SSE frame. Returns `false` when the stream is finished.
    fn apply_sse_frame(&mut self, data: &str, on_delta: &mut dyn FnMut(&ProviderDelta)) -> bool {
        let data = data.trim();
        if data == "[DONE]" {
            return false;
        }
        let Ok(payload) = serde_json::from_str::<Value>(data) else {
            return true;
        };
        let kind = payload.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "done" => false,
            "text.delta" => {
                let text = part_text(&payload, &["delta", "text", "content"]);
                self.emit(on_delta, DeltaKind::Text, &text, None, None);
                true
            }
            "reasoning.delta" => {
                let text = part_text(&payload, &["delta", "reasoning", "text", "content"]);
                self.emit(on_delta, DeltaKind::Reasoning, &text, None, None);
                true
            }
            "tool.args" | "tool.call" | "tool.delta" => {
                let text = part_text(&payload, &["delta", "args", "arguments", "input"]);
                let id = payload
                    .get("id")
                    .or_else(|| payload.get("callID"))
                    .or_else(|| payload.get("toolCallId"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                self.emit(
                    on_delta,
                    DeltaKind::ToolArgs,
                    &text,
                    id,
                    tool_name(&payload),
                );
                true
            }
            "usage" => {
                let usage = usage_from(&payload);
                if usage != Value::Null {
                    self.usage = usage;
                } else if payload.get("usage").is_none() {
                    let usage = Usage::from_provider_value("opencode", &payload);
                    if !usage.is_empty() {
                        self.usage = usage.to_json();
                    }
                }
                true
            }
            _ => {
                // A JSON assistant message may also arrive frame-by-frame.
                self.apply_json_payload(&payload, on_delta);
                true
            }
        }
    }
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

fn frame_data(frame: &[u8]) -> String {
    let text = String::from_utf8_lossy(frame);
    let mut data = String::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
        }
    }
    data
}

pub struct OpenCodeProvider {
    config: ProviderConfig,
    sessions: Mutex<HashMap<String, String>>,
}

impl OpenCodeProvider {
    pub fn new(config: ProviderConfig) -> Self {
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn base(&self) -> String {
        self.config
            .base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_string()
    }

    fn abort_best_effort(&self, session_id: &str) {
        let url = format!("{}/session/{session_id}/abort", self.base());
        let _ = call(
            "POST",
            &url,
            &self.config,
            Some(&json!({})),
            Some(2_000),
            None,
            None,
        );
    }

    fn create_session(&self, cancel: &AtomicBool) -> Result<String, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        let url = format!("{}/session", self.base());
        let response = call(
            "POST",
            &url,
            &self.config,
            Some(&json!({"title": "hans"})),
            None,
            None,
            Some(cancel),
        )
        .map_err(|error| error.sanitized())?;
        if response.status >= 400 {
            return Err(CallError::from_response(&response).sanitized());
        }
        let deadline = Instant::now() + Duration::from_millis(self.config.timeout_ms.max(1));
        let bytes = read_all(response.reader, cancel, deadline).map_err(|error| {
            if error.message == "aborted" {
                "aborted".to_string()
            } else {
                error.sanitized()
            }
        })?;
        let payload: Value = serde_json::from_slice(&bytes).map_err(|_| FIXED_FAIL.to_string())?;
        session_id_from(&payload).ok_or_else(|| FIXED_FAIL.to_string())
    }

    fn session_for(&self, key: Option<&str>, cancel: &AtomicBool) -> Result<String, String> {
        if let Some(key) = key {
            let cached = self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(key)
                .cloned();
            if let Some(id) = cached {
                return Ok(id);
            }
        }
        let id = self.create_session(cancel)?;
        if let Some(key) = key {
            self.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.to_string(), id.clone());
        }
        let base = self.base();
        cache_status(&base, json!({"configured": true, "reachable": true}));
        Ok(id)
    }

    fn recreate_session(&self, key: Option<&str>, cancel: &AtomicBool) -> Result<String, String> {
        let id = self.create_session(cancel)?;
        if let Some(key) = key {
            self.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.to_string(), id.clone());
        }
        Ok(id)
    }

    fn run(
        &self,
        session_key: Option<&str>,
        messages: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        let mut session_id = self.session_for(session_key, cancel)?;
        let prompt = prompt_text(messages);
        let body = json!({
            "parts": [{"type": "text", "text": prompt}],
            "model": self.config.model,
        });
        // One recreate-and-retry when the cached OpenCode session is gone.
        for attempt in 0..2 {
            if cancel.load(Ordering::Relaxed) {
                self.abort_best_effort(&session_id);
                return Err("aborted".to_string());
            }
            let url = format!("{}/session/{session_id}/message", self.base());
            let response = call(
                "POST",
                &url,
                &self.config,
                Some(&body),
                None,
                session_key,
                Some(cancel),
            )
            .map_err(|error| error.sanitized())?;
            if matches!(response.status, 404 | 410) && attempt == 0 && session_key.is_some() {
                session_id = self.recreate_session(session_key, cancel)?;
                continue;
            }
            if response.status >= 400 {
                return Err(CallError::from_response(&response).sanitized());
            }
            return self.finish(response, &session_id, cancel, on_delta);
        }
        Err(FIXED_FAIL.to_string())
    }

    fn finish(
        &self,
        response: CallResponse,
        session_id: &str,
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        let mut acc = Accumulator::new();
        let deadline = Instant::now() + Duration::from_millis(self.config.timeout_ms.max(1));
        if response.content_type.contains("text/event-stream") {
            let mut reader = response.reader;
            let mut buffer: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut finished = false;
            let mut total: usize = 0;
            'outer: loop {
                if cancel.load(Ordering::Relaxed) {
                    self.abort_best_effort(session_id);
                    return Err("aborted".to_string());
                }
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        total += count;
                        if total > MAX_BODY_BYTES {
                            return Err(FIXED_FAIL.to_string());
                        }
                        buffer.extend_from_slice(&chunk[..count]);
                        if buffer.len() > MAX_FRAME_BYTES && take_frame(&buffer).is_none() {
                            return Err(FIXED_FAIL.to_string());
                        }
                    }
                    Err(error) if is_timeout(&error) => {
                        if Instant::now() > deadline {
                            return Err(FIXED_FAIL.to_string());
                        }
                        continue;
                    }
                    Err(_) => return Err(FIXED_FAIL.to_string()),
                }
                while let Some((frame, rest)) = take_frame(&buffer) {
                    if frame.len() > MAX_FRAME_BYTES {
                        return Err(FIXED_FAIL.to_string());
                    }
                    buffer = rest;
                    if cancel.load(Ordering::Relaxed) {
                        self.abort_best_effort(session_id);
                        return Err("aborted".to_string());
                    }
                    let data = frame_data(&frame);
                    if data.is_empty() {
                        continue;
                    }
                    if !acc.apply_sse_frame(&data, on_delta) {
                        finished = true;
                        break 'outer;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        self.abort_best_effort(session_id);
                        return Err("aborted".to_string());
                    }
                }
            }
            if !finished && !buffer.is_empty() {
                let data = frame_data(&buffer);
                if !data.is_empty() {
                    acc.apply_sse_frame(&data, on_delta);
                }
            }
        } else {
            let bytes = read_all(response.reader, cancel, deadline).map_err(|error| {
                if error.message == "aborted" {
                    "aborted".to_string()
                } else {
                    error.sanitized()
                }
            })?;
            if cancel.load(Ordering::Relaxed) {
                self.abort_best_effort(session_id);
                return Err("aborted".to_string());
            }
            let payload: Value =
                serde_json::from_slice(&bytes).map_err(|_| FIXED_FAIL.to_string())?;
            acc.apply_json_payload(&payload, on_delta);
        }
        Ok(ChatResponse {
            content: acc.content,
            tool_calls: Vec::new(),
            usage: acc.usage,
        })
    }
}

impl Provider for OpenCodeProvider {
    fn supports_runtime_capabilities(&self) -> bool {
        false
    }

    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        let _ = tools;
        self.run(None, messages, cancel, &mut |_| {})
    }

    fn chat_stream(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        let _ = tools;
        self.run(None, messages, cancel, on_delta)
    }

    fn chat_for_session(
        &self,
        session_key: &str,
        _user: &str,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        let _ = tools;
        self.run(Some(session_key), messages, cancel, on_delta)
    }
}

fn probe_with_cap(config: &ProviderConfig, cap_ms: u64) -> Value {
    let base = config
        .base_url
        .as_deref()
        .unwrap_or("")
        .trim_end_matches('/');
    let model = config.model.as_deref().unwrap_or("");
    let configured = !base.is_empty() && !model.is_empty();
    if !configured {
        return json!({"configured": false, "reachable": false});
    }
    let timeout = config.timeout_ms.min(cap_ms).max(1);
    let url = format!("{base}/version");
    let outcome = call("GET", &url, config, None, Some(timeout), None, None);
    match outcome {
        Ok(response) if response.status < 400 => {
            let deadline = Instant::now() + Duration::from_millis(timeout.max(200));
            let cancel = AtomicBool::new(false);
            let version = read_all(response.reader, &cancel, deadline)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .and_then(|payload| bounded_version(&payload));
            let mut status = json!({"configured": true, "reachable": true});
            if let Some(version) = version {
                status["version"] = json!(version);
            }
            cache_status(base, status.clone());
            status
        }
        Ok(_) | Err(_) => {
            // Fall back to /config once (some builds expose only that).
            let url = format!("{base}/config");
            match call("GET", &url, config, None, Some(timeout), None, None) {
                Ok(response) if response.status < 400 => {
                    let deadline = Instant::now() + Duration::from_millis(timeout.max(200));
                    let cancel = AtomicBool::new(false);
                    let version = read_all(response.reader, &cancel, deadline)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                        .and_then(|payload| bounded_version(&payload));
                    let mut status = json!({"configured": true, "reachable": true});
                    if let Some(version) = version {
                        status["version"] = json!(version);
                    }
                    cache_status(base, status.clone());
                    status
                }
                _ => {
                    let status = json!({"configured": true, "reachable": false});
                    cache_status(base, status.clone());
                    status
                }
            }
        }
    }
}

/// Sanitized status probe for doctor and the admin status route. Bounded by
/// `config.timeout_ms`, capped at `cap_ms` (callers pass 2_000). Never
/// includes the base URL or any credential.
pub fn probe_status(config: &ProviderConfig) -> Value {
    probe_with_cap(config, 2_000)
}

/// Alias matching the issue wording (`probe_opencode`).
pub fn probe_opencode(config: &ProviderConfig) -> Value {
    probe_status(config)
}

/// Probe with an explicit cap (admin status / doctor pass 2_000 ms).
pub fn probe_status_capped(config: &ProviderConfig, cap_ms: u64) -> Value {
    probe_with_cap(config, cap_ms)
}

pub fn is_opencode_configured(config: &ProviderConfig) -> bool {
    config.kind == "opencode"
        && !config.base_url.as_deref().unwrap_or("").is_empty()
        && !config.model.as_deref().unwrap_or("").is_empty()
}

// Keep Arc imported for embedders constructing shared providers.
#[allow(dead_code)]
fn _shared(config: ProviderConfig) -> Arc<OpenCodeProvider> {
    Arc::new(OpenCodeProvider::new(config))
}
