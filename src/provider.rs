use crate::config::ProviderConfig;
use crate::db::ToolCall;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Value,
}

pub trait Provider: Send + Sync {
    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String>;
}

fn random_call_id() -> String {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes).expect("operating system random source");
    let mut id = String::from("call_");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn normalize_tool_calls(raw: Option<&Value>) -> Vec<ToolCall> {
    let Some(array) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut calls = Vec::new();
    for entry in array {
        let function = entry.get("function").unwrap_or(entry);
        let Some(name) = function.get("name").and_then(Value::as_str) else {
            continue;
        };
        let mut arguments = function
            .get("arguments")
            .or_else(|| entry.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(text) = arguments.as_str() {
            arguments = serde_json::from_str(if text.is_empty() { "{}" } else { text })
                .unwrap_or_else(|_| json!({"_raw": text}));
        }
        if !arguments.is_object() {
            arguments = json!({});
        }
        calls.push(ToolCall {
            id: entry
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(random_call_id),
            name: name.to_string(),
            arguments,
        });
    }
    calls
}

pub struct OpenAIProvider {
    config: ProviderConfig,
}

impl OpenAIProvider {
    pub fn new(config: ProviderConfig) -> Self {
        Self { config }
    }
}

impl Provider for OpenAIProvider {
    fn chat(
        &self,
        messages: &[Value],
        tools: &[Value],
        cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        let base = self.config.base_url.as_deref().unwrap_or("");
        let url = format!("{}/chat/completions", base.trim_end_matches('/'));
        let mut body = json!({
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
        });
        if !tools.is_empty() {
            body["tools"] = Value::Array(tools.to_vec());
            body["tool_choice"] = json!("auto");
        }
        if let Some(max_tokens) = self.config.max_tokens {
            body["max_tokens"] = json!(max_tokens);
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(self.config.timeout_ms))
            .build();
        let response = agent
            .post(&url)
            .set("content-type", "application/json")
            .set(
                "authorization",
                &format!("Bearer {}", self.config.api_key.as_deref().unwrap_or("")),
            )
            .send_string(&body.to_string());
        let text = match response {
            Ok(response) => response
                .into_string()
                .map_err(|e| format!("provider request failed: {e}"))?,
            Err(ureq::Error::Status(status, response)) => {
                let text = response.into_string().unwrap_or_default();
                return Err(format!(
                    "provider returned HTTP {status}: {}",
                    text.chars().take(500).collect::<String>()
                ));
            }
            Err(error) => return Err(format!("provider request failed: {error}")),
        };
        if cancel.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        let payload: Value = serde_json::from_str(&text).map_err(|_| {
            format!(
                "provider returned invalid JSON: {}",
                text.chars().take(200).collect::<String>()
            )
        })?;
        let message = payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
            .ok_or_else(|| "provider response contains no message".to_string())?;
        Ok(ChatResponse {
            content: message
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            tool_calls: normalize_tool_calls(message.get("tool_calls")),
            usage: payload.get("usage").cloned().unwrap_or(Value::Null),
        })
    }
}

/// Deterministic provider for tests and smoke runs. It follows a configured
/// script or the shortcuts `shell: <command>`, `write: <path> | <content>` and
/// `code: <program>`.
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

impl Provider for FakeProvider {
    fn chat(
        &self,
        messages: &[Value],
        _tools: &[Value],
        _cancel: &AtomicBool,
    ) -> Result<ChatResponse, String> {
        if let Some(entry) = self
            .script
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
        {
            if let Some(content) = entry.get("content").and_then(Value::as_str) {
                return Ok(ChatResponse {
                    content: content.to_string(),
                    tool_calls: Vec::new(),
                    usage: Value::Null,
                });
            }
            if let Some(tool) = entry.get("tool").and_then(Value::as_str) {
                return Ok(ChatResponse {
                    content: String::new(),
                    tool_calls: vec![ToolCall {
                        id: random_call_id(),
                        name: tool.to_string(),
                        arguments: entry.get("args").cloned().unwrap_or_else(|| json!({})),
                    }],
                    usage: Value::Null,
                });
            }
        }
        let last = messages.last().cloned().unwrap_or(Value::Null);
        if last.get("role").and_then(Value::as_str) == Some("tool") {
            let output = last.get("content").and_then(Value::as_str).unwrap_or("");
            return Ok(ChatResponse {
                content: format!("Tool result:\n{output}"),
                tool_calls: Vec::new(),
                usage: Value::Null,
            });
        }
        let user_text = if last.get("role").and_then(Value::as_str) == Some("user") {
            last.get("content").and_then(Value::as_str).unwrap_or("")
        } else {
            ""
        };
        if let Some(command) = user_text.strip_prefix("shell:") {
            return Ok(ChatResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: random_call_id(),
                    name: "shell".to_string(),
                    arguments: json!({"command": command.trim()}),
                }],
                usage: Value::Null,
            });
        }
        if let Some(rest) = user_text.strip_prefix("write:") {
            if let Some((path, content)) = rest.split_once('|') {
                return Ok(ChatResponse {
                    content: String::new(),
                    tool_calls: vec![ToolCall {
                        id: random_call_id(),
                        name: "write_file".to_string(),
                        arguments: json!({"path": path.trim(), "content": content}),
                    }],
                    usage: Value::Null,
                });
            }
        }
        if let Some(program) = user_text.strip_prefix("code:") {
            return Ok(ChatResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: random_call_id(),
                    name: "code".to_string(),
                    arguments: json!({"source": program.trim()}),
                }],
                usage: Value::Null,
            });
        }
        Ok(ChatResponse {
            content: format!("Echo: {user_text}"),
            tool_calls: Vec::new(),
            usage: Value::Null,
        })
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
            content: "No model provider is configured. Add a provider block (type \"openai\", baseUrl, apiKey, model) to hans.json and restart Hans.".to_string(),
            tool_calls: Vec::new(),
            usage: Value::Null,
        })
    }
}

pub fn create_provider(config: &ProviderConfig) -> Arc<dyn Provider> {
    match config.kind.as_str() {
        "openai" => Arc::new(OpenAIProvider::new(config.clone())),
        "fake" => Arc::new(FakeProvider::new(config)),
        _ => Arc::new(NoProvider),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_string_arguments() {
        let raw = json!([{
            "id": "call_1",
            "function": {"name": "shell", "arguments": "{\"command\":\"pwd\"}"}
        }]);
        let calls = normalize_tool_calls(Some(&raw));
        assert_eq!(calls[0].name, "shell");
        assert_eq!(calls[0].arguments["command"], "pwd");
    }

    #[test]
    fn fake_provider_understands_code_shortcut() {
        let provider = FakeProvider::new(&ProviderConfig {
            kind: "fake".to_string(),
            base_url: None,
            api_key: None,
            model: None,
            temperature: 0.0,
            max_tokens: None,
            timeout_ms: 1000,
            script: Vec::new(),
        });
        let response = provider
            .chat(
                &[json!({"role": "user", "content": "code: return 1 + 2"})],
                &[],
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(response.tool_calls[0].name, "code");
        assert_eq!(response.tool_calls[0].arguments["source"], "return 1 + 2");
    }
}
