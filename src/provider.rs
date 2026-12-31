use crate::config::ProviderConfig;
use crate::db::ToolCall;
pub use crate::provider_error::ProviderFailure;
use crate::provider_error::{read_error_body_until, retry_after_seconds, UpstreamError};
use crate::USER_AGENT;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Conversation routing header sent on chat turns (issue #146).
pub(crate) const SESSION_HEADER: &str = "x-opencode-session";

#[derive(Clone, Debug)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaKind {
    Text,
    Reasoning,
    ToolArgs,
}

#[derive(Clone, Debug)]
pub struct ProviderDelta {
    pub kind: DeltaKind,
    pub text: String,
    pub tool_call_id: Option<String>,
    /// The tool name once the stream has identified it; lets the turn drop
    /// argument deltas of tools whose arguments must never be streamed.
    pub tool_name: Option<String>,
    pub ordinal: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
}

impl Usage {
    pub fn is_empty(&self) -> bool {
        self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.reasoning_tokens.is_none()
            && self.cache_read_tokens.is_none()
            && self.cache_write_tokens.is_none()
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Generic usage parse for the wire shapes providers return: OpenAI uses
    /// `prompt_tokens`/`completion_tokens` (with detail objects), Anthropic
    /// uses `input_tokens`/`output_tokens` plus cache counters.
    pub fn from_provider_value(kind: &str, value: &Value) -> Usage {
        let get = |keys: &[&str]| -> Option<u64> {
            keys.iter()
                .find_map(|key| value.get(*key).and_then(Value::as_u64))
        };
        let detail = |parent: &str, key: &str| -> Option<u64> {
            value
                .get(parent)
                .and_then(|parent| parent.get(key))
                .and_then(Value::as_u64)
        };
        let _ = kind;
        Usage {
            input_tokens: get(&[
                "input_tokens",
                "inputTokens",
                "prompt_tokens",
                "promptTokens",
            ]),
            output_tokens: get(&[
                "output_tokens",
                "outputTokens",
                "completion_tokens",
                "completionTokens",
            ]),
            reasoning_tokens: get(&["reasoning_tokens", "reasoningTokens"])
                .or_else(|| detail("completion_tokens_details", "reasoning_tokens")),
            cache_read_tokens: get(&[
                "cache_read_input_tokens",
                "cacheReadInputTokens",
                "cache_read_tokens",
                "cacheReadTokens",
            ])
            .or_else(|| detail("prompt_tokens_details", "cached_tokens")),
            cache_write_tokens: get(&[
                "cache_creation_input_tokens",
                "cacheCreationInputTokens",
                "cache_write_tokens",
                "cacheWriteTokens",
            ]),
        }
    }
}

/// Opaque per-turn vision request. Only the internal accepted turn can
/// supply a prepared reference; no persistent message carries this type.
pub struct NativeVisionInput<'a> {
    pub(crate) assets: &'a crate::prepared_turn_assets::PreparedTurnAssets,
    pub(crate) current: usize,
}

pub trait Provider: Send + Sync {
    /// Native providers accept Hans's actual tool manifest; externally
    /// managed loops must explicitly reject the opt-in runtime contract.
    fn supports_runtime_capabilities(&self) -> bool {
        true
    }

    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String>;
    fn chat_stream(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        let response = self.chat(messages, tools, cancel)?;
        emit_full_response(&response, on_delta);
        Ok(response)
    }
    fn chat_for_session(
        &self,
        _session_key: &str,
        _user: &str,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, String> {
        self.chat_stream(messages, tools, cancel, on_delta)
    }

    #[allow(clippy::too_many_arguments)]
    fn chat_for_session_vision(
        &self,
        _session_key: &str,
        _user: &str,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
        _on_delta: &mut dyn FnMut(&ProviderDelta),
        _vision: &NativeVisionInput<'_>,
    ) -> Result<ChatResponse, ProviderFailure> {
        Err("selected provider does not support native image input"
            .to_string()
            .into())
    }

    /// Summary calls never offer tools. Native implementations use the
    /// non-redirecting transport and do not attach the original session.
    fn chat_for_compaction(
        &self,
        messages: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        self.chat(messages, &[], cancel)
    }

    /// Typed transport failure classification for callers that need it.
    /// The default is deliberately terminal: opaque/custom/remote-agent
    /// errors are never inferred from strings to be retry-safe.
    fn chat_for_session_classified(
        &self,
        session_key: &str,
        user: &str,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
        on_delta: &mut dyn FnMut(&ProviderDelta),
    ) -> Result<ChatResponse, ProviderFailure> {
        self.chat_for_session(session_key, user, messages, tools, cancel, on_delta)
            .map_err(ProviderFailure::from)
    }
}

fn random_call_id() -> String {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes).expect("operating system random source");
    format!(
        "call_{}",
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// Emit a non-streaming response as one text delta: the shared fallback for
/// providers (or wire formats) without a true stream.
pub(crate) fn emit_full_response(
    response: &ChatResponse,
    on_delta: &mut dyn FnMut(&ProviderDelta),
) {
    if !response.content.is_empty() {
        on_delta(&ProviderDelta {
            kind: DeltaKind::Text,
            text: response.content.clone(),
            tool_call_id: None,
            tool_name: None,
            ordinal: 0,
        });
    }
}

fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Null) => String::new(),
        Some(value) => value.to_string(),
        None => String::new(),
    }
}

/// Shared JSON POST. Diagnostics never echo the upstream body (it may
/// reflect the configured key or other secrets): only the status, a
/// sanitized upstream code and a retry hint are returned, and the body is
/// capped at 16 MiB.
const MAX_PROVIDER_BODY_BYTES: u64 = 16 * 1024 * 1024;

#[rustfmt::skip]
fn http_json(url: &str, config: &ProviderConfig, headers: &[(&str, &str)], body: &Value) -> Result<Value, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(config.timeout_ms))
        .user_agent(USER_AGENT)
        .build();
    let mut request = agent.post(url).set("content-type", "application/json");
    for (name, value) in headers { request = request.set(name, value); }
    let deadline = Instant::now() + Duration::from_millis(config.timeout_ms.max(1));
    let response = match request.send_string(&body.to_string()) {
        Ok(response) => response,
        Err(ureq::Error::Status(status, response)) => {
            let retry_after = response.header("retry-after").and_then(retry_after_seconds);
            let body = read_error_body_until(response.into_reader(), deadline, || false);
            let upstream = UpstreamError::from_body(status, &body, retry_after);
            return Err(format!("provider request failed ({})", upstream.detail()));
        }
        Err(_error) => return Err("provider request failed".to_string()),
    };
    let mut bytes = Vec::new();
    response.into_reader().take(MAX_PROVIDER_BODY_BYTES + 1).read_to_end(&mut bytes)
        .map_err(|_| "provider request failed".to_string())?;
    if bytes.len() as u64 > MAX_PROVIDER_BODY_BYTES {
        return Err("provider request failed: response too large".to_string());
    }
    serde_json::from_slice(&bytes).map_err(|_| "provider returned invalid JSON".to_string())
}

#[rustfmt::skip]
pub(crate) fn normalize_tool_calls(raw: Option<&Value>) -> Vec<ToolCall> {
    let Some(array) = raw.and_then(Value::as_array) else { return Vec::new() };
    array.iter().filter_map(|entry| {
        let function = entry.get("function").unwrap_or(entry);
        let name = function.get("name")?.as_str()?;
        let mut arguments = function.get("arguments").or_else(|| entry.get("arguments")).cloned().unwrap_or_else(|| json!({}));
        if let Some(value) = arguments.as_str() {
            arguments = serde_json::from_str(if value.is_empty() { "{}" } else { value }).unwrap_or_else(|_| json!({"_raw": value}));
        }
        if !arguments.is_object() { arguments = json!({}); }
        Some(ToolCall {
            id: entry.get("id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(random_call_id),
            name: name.to_string(), arguments,
        })
    }).collect()
}

#[rustfmt::skip]
fn parse_openai(payload: &Value) -> Result<ChatResponse, String> {
    let message = payload.get("choices").and_then(Value::as_array).and_then(|c| c.first())
        .and_then(|c| c.get("message")).ok_or("provider response contains no message")?;
    Ok(ChatResponse {
        content: message.get("content").and_then(Value::as_str).unwrap_or("").to_string(),
        tool_calls: normalize_tool_calls(message.get("tool_calls")),
        usage: payload.get("usage").cloned().unwrap_or(Value::Null),
    })
}

/// OpenAI tool_calls carry JSON strings; Anthropic uses structured `input`.
#[rustfmt::skip]
fn json_input(value: Option<&Value>) -> Value {
    match value {
        Some(Value::String(value)) => serde_json::from_str(value).unwrap_or_else(|_| json!({"_raw": value})),
        Some(value) if value.is_object() => value.clone(),
        _ => json!({}),
    }
}

/// (system prompt, Anthropic messages). Consecutive tool results are merged
/// into one user message, as required by the Messages API.
#[rustfmt::skip]
pub(crate) fn anthropic_messages(messages: &[Value]) -> (Option<String>, Vec<Value>) {
    let (system, converted, _) = anthropic_messages_indexed(messages, None);
    (system, converted)
}

#[rustfmt::skip]
pub(crate) fn anthropic_messages_indexed(messages: &[Value], selected: Option<usize>) -> (Option<String>, Vec<Value>, Option<usize>) {
    let (mut system, mut out, mut results) = (String::new(), Vec::new(), Vec::new());
    let mut current = None;
    for (index, message) in messages.iter().enumerate() {
        let role = message.get("role").and_then(Value::as_str).unwrap_or("");
        let content = text(message.get("content"));
        if role == "system" { system.push_str(&content); continue; }
        if role == "tool" {
            results.push(json!({"type":"tool_result","tool_use_id":message.get("tool_call_id").cloned().unwrap_or(Value::Null),"content":content}));
            continue;
        }
        if !results.is_empty() { out.push(json!({"role":"user","content":std::mem::take(&mut results)})); }
        let mut blocks = Vec::new();
        if !content.is_empty() { blocks.push(json!({"type":"text","text":content})); }
        if role == "assistant" {
            for call in message.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                let function = call.get("function").unwrap_or(call);
                let mut block = json!({"type":"tool_use","id":text(call.get("id")),"name":text(function.get("name"))});
                block["input"] = json_input(function.get("arguments"));
                blocks.push(block);
            }
        }
        let role = if role == "assistant" { "assistant" } else { "user" };
        if selected == Some(index) && role == "user" { current = Some(out.len()); }
        out.push(json!({"role":role,"content":blocks}));
    }
    if !results.is_empty() { out.push(json!({"role":"user","content":results})); }
    (if system.is_empty() { None } else { Some(system) }, out, current)
}

/// OpenAI definitions use `function.parameters`; Anthropic uses `input_schema`.
#[rustfmt::skip]
pub(crate) fn anthropic_tools(tools: &[Value]) -> Vec<Value> {
    tools.iter().filter_map(|tool| {
        let function = tool.get("function").unwrap_or(tool);
        let name = function.get("name")?.as_str()?;
        Some(json!({"name":name,"description":text(function.get("description")),
            "input_schema":function.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object"}))}))
    }).collect()
}

#[rustfmt::skip]
fn parse_anthropic(payload: &Value) -> Result<ChatResponse, String> {
    let blocks = payload.get("content").and_then(Value::as_array).ok_or("provider response contains no content blocks")?;
    let (mut content, mut calls) = (String::new(), Vec::new());
    for block in blocks {
        match block.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => content.push_str(&text(block.get("text"))),
            "tool_use" => calls.push(json!({"id":text(block.get("id")),"function":{
                "name":text(block.get("name")),"arguments":block.get("input").cloned().unwrap_or_else(|| json!({}))}})),
            _ => {}
        }
    }
    Ok(ChatResponse { content, tool_calls: normalize_tool_calls(Some(&Value::Array(calls))), usage: payload.get("usage").cloned().unwrap_or(Value::Null) })
}

/// A decision is data, not free text. Only an exact match with an offered tool
/// name becomes a tool call; every other answer stays in `content` as JSON.
#[rustfmt::skip]
fn decision(tools: &[Value], payload: &Value) -> Result<ChatResponse, String> {
    let answers = payload.get("answers").and_then(Value::as_object).ok_or("system-one response contains no answers")?;
    let offered: Vec<&str> = tools.iter().filter_map(|t| t.get("function").unwrap_or(t).get("name").and_then(Value::as_str)).collect();
    let mut selected: Option<(&Value, &str)> = None;
    for (topic, answer) in answers {
        let kind = answer.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "choice" | "noul" | "score" | "box") {
            return Err(format!("system-one answer \"{topic}\" has unsupported or missing type: \"{kind}\""));
        }
        if selected.is_none() || topic == "tool" { selected = Some((answer, topic)); }
    }
    let Some((answer, _)) = selected else { return Err("system-one response has no answers".to_string()) };
    let choice = answer.get("choice").and_then(Value::as_str);
    let tool_calls = if answer.get("type").and_then(Value::as_str) == Some("choice")
        && choice.is_some_and(|label| offered.contains(&label)) {
        vec![ToolCall { id: random_call_id(), name: choice.unwrap().to_string(), arguments: json!({}) }]
    } else { Vec::new() };
    Ok(ChatResponse { content: answer.to_string(), tool_calls, usage: payload.get("usage").cloned().unwrap_or(Value::Null) })
}

/// One HTTP provider; `kind` selects the wire format and response decoder.
pub struct RemoteProvider {
    config: ProviderConfig,
}
pub type OpenAIProvider = RemoteProvider;
pub type AnthropicProvider = RemoteProvider;
pub type SystemOneProvider = RemoteProvider;
impl RemoteProvider {
    pub fn new(config: ProviderConfig) -> Self {
        Self { config }
    }
    pub(crate) fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// Shared non-streaming request. `session_key` is set only for chat
    /// turns (issue #146); decision and embedding calls use `chat` and
    /// therefore never carry the per-conversation header.
    #[rustfmt::skip]
    pub(crate) fn chat_with(&self, session_key: Option<&str>, messages: &[Value], tools: &[Value], cancel: &AtomicBool) -> Result<ChatResponse, String> {
        if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
        let base = self.config.base_url.as_deref().unwrap_or("");
        let key = self.config.api_key.clone().unwrap_or_default();
        let auth = format!("Bearer {key}");
        let (url, body, mut headers) = match self.config.kind.as_str() {
            "anthropic" => {
                let root = if base.is_empty() { "https://api.anthropic.com" } else { base };
                let (system, converted) = anthropic_messages(messages);
                let mut body = json!({"model":self.config.model,"max_tokens":self.config.max_tokens.unwrap_or(4096),"messages":converted});
                if let Some(system) = system { body["system"] = json!(system); }
                let definitions = anthropic_tools(tools);
                if !definitions.is_empty() { body["tools"] = Value::Array(definitions); }
                (format!("{}/v1/messages",root.trim_end_matches('/')), body, vec![("x-api-key",key.as_str()),("anthropic-version","2023-06-01")])
            }
            "system-one" | "jev" => {
                let root = if base.is_empty() { "https://api.typesafe.ai" } else { base };
                let state = serde_json::to_string(messages).map_err(|e| format!("cannot serialize session state: {e}"))?;
                let questions = self.config.questions.clone().unwrap_or_else(|| {
                    let criteria = Map::from_iter(anthropic_tools(tools).iter().filter_map(|t| t.get("name").and_then(Value::as_str)).map(|n| (n.to_string(), Value::Null)));
                    json!({"tool":{"type":"choice","criteria":Value::Object(criteria)}})
                });
                (format!("{}/v1/systemone",root.trim_end_matches('/')),
                 json!({"state":state,"questions":questions,"model":self.config.model}), vec![("authorization",auth.as_str())])
            }
            _ => {
                let mut body = json!({"model":self.config.model,"messages":messages,"temperature":self.config.temperature});
                if !tools.is_empty() { body["tools"] = Value::Array(tools.to_vec()); body["tool_choice"] = json!("auto"); }
                if let Some(max_tokens) = self.config.max_tokens { body["max_tokens"] = json!(max_tokens); }
                (format!("{}/chat/completions",base.trim_end_matches('/')), body, vec![("authorization",auth.as_str())])
            }
        };
        if let Some(session_key) = session_key { headers.push((SESSION_HEADER, session_key)); }
        let payload = http_json(&url, &self.config, &headers, &body)?;
        if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
        match self.config.kind.as_str() {
            "anthropic" => parse_anthropic(&payload),
            "system-one" | "jev" => decision(tools, &payload),
            _ => parse_openai(&payload),
        }
    }
}

#[rustfmt::skip]
impl Provider for RemoteProvider {
    fn chat(&self, messages: &[Value], tools: &[Value], cancel: &AtomicBool) -> Result<ChatResponse, String> {
        self.chat_with(None, messages, tools, cancel)
    }

    fn chat_for_session(&self, session_key: &str, _user: &str, messages: &[Value], tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta)) -> Result<ChatResponse, String> {
        self.chat_stream_impl(Some(session_key), messages, tools, cancel, on_delta)
    }

    fn chat_stream(&self, messages: &[Value], tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta)) -> Result<ChatResponse, String> {
        self.chat_stream_impl(None, messages, tools, cancel, on_delta)
    }

    fn chat_for_compaction(&self, messages: &[Value], cancel: &AtomicBool) -> Result<ChatResponse,String> {
        self.chat_stream_impl_classified(None, messages, &[], cancel, &mut |_| {}, true).map_err(|error| error.to_string())
    }

    fn chat_for_session_vision(&self, session_key: &str, _user: &str, messages: &[Value], tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta), vision: &NativeVisionInput<'_>) -> Result<ChatResponse, ProviderFailure> {
        self.chat_stream_impl_selected(Some(session_key), messages, tools, cancel, on_delta, true, Some(vision))
    }

    fn chat_for_session_classified(&self, session_key: &str, _user: &str, messages: &[Value], tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta)) -> Result<ChatResponse, ProviderFailure> {
        self.chat_stream_impl_classified(Some(session_key), messages, tools, cancel, on_delta, true)
    }
}

/// Deterministic provider for tests and smoke runs: scripted replies or the
/// `shell:`, `write:` and `code:` shortcuts.
pub struct FakeProvider {
    script: Mutex<VecDeque<Value>>,
}
impl FakeProvider {
    pub fn new(config: &ProviderConfig) -> Self {
        Self {
            script: Mutex::new(config.script.iter().cloned().collect()),
        }
    }
}
/// Deterministic fake usage (issues #52/#54): `prompt_tokens` is the total
/// character count of the request messages divided by 4 (integer), plus 1;
/// `completion_tokens` is the reply content length divided by 4, plus 1. A
/// script entry's explicit `"usage"` object always wins.
fn fake_usage(messages: &[Value], content: &str, explicit: Option<&Value>) -> Value {
    if let Some(value) = explicit.filter(|v| !v.is_null()) {
        return value.clone();
    }
    let prompt_chars: usize = messages
        .iter()
        .map(|message| message.to_string().len())
        .sum();
    json!({
        "prompt_tokens": (prompt_chars / 4 + 1) as u64,
        "completion_tokens": (content.chars().count() / 4 + 1) as u64,
    })
}

#[rustfmt::skip]
impl Provider for FakeProvider {
    fn chat(&self, messages: &[Value], tools: &[Value], cancel: &AtomicBool) -> Result<ChatResponse, String> {
        self.fake_chat(messages, tools, cancel, &mut |_| {})
    }
    fn chat_stream(&self, messages: &[Value], tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta)) -> Result<ChatResponse, String> {
        self.fake_chat(messages, tools, cancel, on_delta)
    }
}

impl FakeProvider {
    /// Shared script/shortcut logic. Script entries may carry `"deltas"`
    /// (text), `"reasoning_deltas"`, `"tool_args_deltas"` (strings, or
    /// `{"toolCallId","delta"}` objects) and `"usage"`. Ordinals are
    /// monotonic per kind (tool args per tool call), starting at 0.
    #[rustfmt::skip]
    fn fake_chat(&self, messages: &[Value], _tools: &[Value], cancel: &AtomicBool, on_delta: &mut dyn FnMut(&ProviderDelta)) -> Result<ChatResponse, String> {
        let mut text_ord = 0u64;
        let mut reason_ord = 0u64;
        let mut emit_text = |on_delta: &mut dyn FnMut(&ProviderDelta), text: &str| -> Result<(), String> {
            if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
            if !text.is_empty() {
                on_delta(&ProviderDelta { kind: DeltaKind::Text, text: text.to_string(), tool_call_id: None, tool_name: None, ordinal: text_ord });
                text_ord += 1;
            }
            Ok(())
        };
        let entry = self.script.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
        if let Some(entry) = entry {
            let usage = entry.get("usage");
            let mut tool_obj: HashMap<String, u64> = HashMap::new();
            let mut tool_calls: Vec<ToolCall> = Vec::new();
            let mut content = String::new();
            if let Some(deltas) = entry.get("deltas").and_then(Value::as_array) {
                for delta in deltas {
                    let part = delta.as_str().unwrap_or("");
                    content.push_str(part);
                    emit_text(on_delta, part)?;
                }
            }
            if let Some(deltas) = entry.get("reasoning_deltas").and_then(Value::as_array) {
                for delta in deltas {
                    if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
                    let part = delta.as_str().unwrap_or("");
                    if !part.is_empty() {
                        on_delta(&ProviderDelta { kind: DeltaKind::Reasoning, text: part.to_string(), tool_call_id: None, tool_name: None, ordinal: reason_ord });
                        reason_ord += 1;
                    }
                }
            }
            if let Some(text) = entry.get("content").and_then(Value::as_str) {
                if content.is_empty() { emit_text(on_delta, text)?; }
                content = text.to_string();
            }
            if let Some(tool) = entry.get("tool").and_then(Value::as_str) {
                let mut arguments = entry.get("args").cloned().unwrap_or_else(|| json!({}));
                let call_id = entry.get("tool_call_id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(random_call_id);
                if let Some(deltas) = entry.get("tool_args_deltas").and_then(Value::as_array) {
                    let mut joined = String::new();
                    for delta in deltas {
                        if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
                        let (part, id) = match delta {
                            Value::String(s) => (s.as_str(), call_id.clone()),
                            other => (other.get("delta").and_then(Value::as_str).unwrap_or(""), other.get("toolCallId").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| call_id.clone())),
                        };
                        joined.push_str(part);
                        let ord = tool_obj.entry(id.clone()).or_insert(0);
                        if !part.is_empty() || true {
                            on_delta(&ProviderDelta { kind: DeltaKind::ToolArgs, text: part.to_string(), tool_call_id: Some(id.clone()), tool_name: Some(tool.to_string()), ordinal: *ord });
                            *ord += 1;
                        }
                    }
                    if entry.get("args").is_none() && !joined.is_empty() {
                        arguments = serde_json::from_str(&joined).unwrap_or_else(|_| json!({"_raw": joined}));
                    }
                    if !arguments.is_object() { arguments = json!({}); }
                }
                tool_calls.push(ToolCall { id: call_id, name: tool.to_string(), arguments });
            }
            return Ok(ChatResponse { content: content.clone(), tool_calls, usage: fake_usage(messages, &content, usage) });
        }
        let reply = |content: String, tool: Option<(&str, Value)>, on_delta: &mut dyn FnMut(&ProviderDelta), text_ord: &mut u64| -> Result<ChatResponse, String> {
            if cancel.load(Ordering::Relaxed) { return Err("aborted".to_string()); }
            if !content.is_empty() {
                on_delta(&ProviderDelta { kind: DeltaKind::Text, text: content.clone(), tool_call_id: None, tool_name: None, ordinal: *text_ord });
                *text_ord += 1;
            }
            let tool_calls = tool.map(|(name, arguments)| ToolCall { id: random_call_id(), name: name.into(), arguments }).into_iter().collect();
            Ok(ChatResponse { content: content.clone(), tool_calls, usage: fake_usage(messages, &content, None) })
        };
        let last = messages.last().cloned().unwrap_or(Value::Null);
        if last.get("role").and_then(Value::as_str) == Some("tool") {
            let output = last.get("content").and_then(Value::as_str).unwrap_or("");
            return reply(format!("Tool result:\n{output}"), None, on_delta, &mut text_ord);
        }
        let user_text = if last.get("role").and_then(Value::as_str) == Some("user") {
            last.get("content").and_then(Value::as_str).unwrap_or("")
        } else { "" };
        let shortcut = user_text.strip_prefix("shell:").map(|v| ("shell", json!({"command":v.trim()})))
            .or_else(|| user_text.strip_prefix("write:").and_then(|r| r.split_once('|'))
                .map(|(p,c)| ("write_file", json!({"path":p.trim(),"content":c}))))
            .or_else(|| user_text.strip_prefix("code:").map(|v| ("code", json!({"source":v.trim()}))));
        if let Some((name, arguments)) = shortcut { return reply(String::new(), Some((name, arguments)), on_delta, &mut text_ord); }
        reply(format!("Echo: {user_text}"), None, on_delta, &mut text_ord)
    }
}

pub struct NoProvider;
impl Provider for NoProvider {
    fn chat(
        &self,
        _messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        Ok(ChatResponse {
            content: "No model provider is configured. Add a provider block (type \"openai\", \"anthropic\" or \"system-one\"/\"jev\", baseUrl, apiKey, model) to hans.json and restart Hans.".to_string(),
            tool_calls: Vec::new(), usage: Value::Null,
        })
    }
}

pub fn create_provider(config: &ProviderConfig) -> Arc<dyn Provider> {
    match config.kind.as_str() {
        // A remote kind without a usable key (absent, or the explicit empty
        // key written by runtime key revocation, issue #60) resolves to the
        // NoProvider guidance instead of failing every request remotely.
        "openai" | "anthropic" | "system-one" | "jev" => {
            if config.api_key.as_deref().is_some_and(|key| !key.is_empty()) {
                Arc::new(RemoteProvider::new(config.clone()))
            } else {
                Arc::new(NoProvider)
            }
        }
        "opencode" => Arc::new(crate::provider_opencode::OpenCodeProvider::new(
            config.clone(),
        )),
        "fake" => Arc::new(FakeProvider::new(config)),
        _ => Arc::new(NoProvider),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(kind: &str) -> ProviderConfig {
        ProviderConfig {
            kind: kind.to_string(),
            base_url: None,
            api_key: None,
            model: None,
            temperature: 0.0,
            max_tokens: None,
            timeout_ms: 1000,
            script: Vec::new(),
            questions: None,
            allowed_users: Vec::new(),
        }
    }
    #[test]
    fn normalizes_string_arguments() {
        let raw = json!([{"id":"call_1","function":{"name":"shell","arguments":"{\"command\":\"pwd\"}"}}]);
        let calls = normalize_tool_calls(Some(&raw));
        assert_eq!(calls[0].name, "shell");
        assert_eq!(calls[0].arguments["command"], "pwd");
    }
    #[test]
    fn usage_parses_openai_and_anthropic_shapes() {
        let openai = Usage::from_provider_value(
            "openai",
            &json!({"prompt_tokens": 10, "completion_tokens": 5, "completion_tokens_details": {"reasoning_tokens": 2}, "prompt_tokens_details": {"cached_tokens": 3}}),
        );
        assert_eq!(openai.input_tokens, Some(10));
        assert_eq!(openai.output_tokens, Some(5));
        assert_eq!(openai.reasoning_tokens, Some(2));
        assert_eq!(openai.cache_read_tokens, Some(3));
        assert!(!openai.is_empty());
        let anthropic = Usage::from_provider_value(
            "anthropic",
            &json!({"input_tokens": 7, "output_tokens": 4, "cache_read_input_tokens": 1, "cache_creation_input_tokens": 2}),
        );
        assert_eq!(anthropic.input_tokens, Some(7));
        assert_eq!(anthropic.cache_write_tokens, Some(2));
        assert!(Usage::default().is_empty());
        assert_eq!(Usage::default().to_json(), json!({}));
    }

    #[test]
    fn fake_provider_understands_code_shortcut() {
        let response = FakeProvider::new(&config("fake"))
            .chat(
                &[json!({"role":"user","content":"code: return 1 + 2"})],
                &[],
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(response.tool_calls[0].name, "code");
        assert_eq!(response.tool_calls[0].arguments["source"], "return 1 + 2");
    }
}
