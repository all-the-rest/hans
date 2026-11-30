use crate::config::{AgentConfig, LimitsConfig};
use crate::db::{now_ms, Message, NewMessage, Session, Store};
use crate::provider::Provider;
use crate::ratelimit::RateLimiter;
use crate::sandbox::Sandbox;
use crate::tools::{execute_tool, tool_definitions};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const SYSTEM_PROMPT: &str = "You are Hans, a coding agent.

You work exclusively inside the current user's isolated Linux sandbox. Your working directory is a private workspace directory and the only persistent place. The sandbox has no network access and cannot reach other users' data.

Rules:
- Address files with paths relative to the workspace; the workspace is the working directory.
- Absolute paths outside the workspace are blocked by the kernel. Use the tools to inspect and change files.
- Never claim that a command ran or a file changed unless a tool result proves it.
- Prefer small, verifiable steps. Read before editing.
- Use the `code` tool (Code Mode) to batch several tool calls into one confined JavaScript program when that is clearer or cheaper than one call per step.
- Answer in the language the user writes in.
- If a task needs network access or credentials, explain that the sandbox intentionally blocks it.";

fn to_provider_messages(history: &[Message]) -> Vec<Value> {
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

fn title_from(text: &str) -> String {
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("New session")
        .trim()
        .chars()
        .take(80)
        .collect()
}

pub struct Agent {
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    provider: Arc<dyn Provider>,
    config: AgentConfig,
    locks: Mutex<HashMap<String, u64>>,
    next_token: AtomicU64,
    limits: LimitsConfig,
    limiter: Arc<RateLimiter>,
}

impl Agent {
    pub fn new(
        store: Arc<Store>,
        sandbox: Arc<Sandbox>,
        provider: Arc<dyn Provider>,
        config: AgentConfig,
        limits: LimitsConfig,
        limiter: Arc<RateLimiter>,
    ) -> Self {
        Self {
            store,
            sandbox,
            provider,
            config,
            locks: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            limits,
            limiter,
        }
    }

    pub fn is_busy(&self, session_id: &str) -> bool {
        self.locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(session_id)
    }

    /// Atomic reservation used by the HTTP layer before it starts an SSE stream.
    pub fn reserve(&self, session_id: &str) -> Option<u64> {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if locks.contains_key(session_id) {
            return None;
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        locks.insert(session_id.to_string(), token);
        Some(token)
    }

    pub fn release(&self, session_id: &str, token: u64) {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if locks.get(session_id) == Some(&token) {
            locks.remove(session_id);
        }
    }

    pub fn run(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
        lock: Option<u64>,
    ) -> Result<Message, String> {
        let (token, owned) = match lock {
            Some(token) => (token, false),
            None => match self.reserve(&session.id) {
                Some(token) => (token, true),
                None => return Err("session is already running".to_string()),
            },
        };
        let result = self.run_unlocked(session, username, text, emit, cancel);
        if owned {
            self.release(&session.id, token);
        }
        result
    }

    fn run_unlocked(
        &self,
        session: &Session,
        username: &str,
        text: &str,
        emit: &mut dyn FnMut(&Value) -> bool,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Message, String> {
        let content = text.trim();
        if content.is_empty() {
            return Err("message must not be empty".to_string());
        }
        if content.len() > 128 * 1024 {
            return Err("message exceeds 128 KiB".to_string());
        }

        let user_message = self.store.add_message(
            &session.id,
            username,
            NewMessage {
                role: "user",
                content,
                ..Default::default()
            },
        )?;
        if session.title.is_empty() {
            self.store
                .rename_session(&session.id, username, &title_from(content))?;
        }
        if !emit(&json!({"type": "user", "message": user_message})) {
            return Err("client disconnected".to_string());
        }

        let system_message = json!({
            "role": "system",
            "content": format!(
                "{SYSTEM_PROMPT}\n\nSandbox user: {username}\nWorkspace: the current working directory"
            ),
        });
        let tools = tool_definitions();

        for step in 1..=self.config.max_steps {
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            if !emit(&json!({"type": "step", "step": step})) {
                return Err("client disconnected".to_string());
            }
            let history =
                self.store
                    .recent_messages(&session.id, username, self.config.history_messages)?;
            let mut messages = vec![system_message.clone()];
            messages.extend(to_provider_messages(&history));

            let response = self.provider.chat(&messages, &tools, cancel)?;
            if cancel.load(Ordering::Relaxed) {
                return Err("aborted".to_string());
            }
            let calls = response.tool_calls;

            if calls.is_empty() {
                let assistant = self.store.add_message(
                    &session.id,
                    username,
                    NewMessage {
                        role: "assistant",
                        content: &response.content,
                        ..Default::default()
                    },
                )?;
                if !emit(&json!({"type": "assistant", "message": assistant})) {
                    return Err("client disconnected".to_string());
                }
                emit(&json!({"type": "done", "steps": step}));
                return Ok(assistant);
            }

            let assistant = self.store.add_message(
                &session.id,
                username,
                NewMessage {
                    role: "assistant",
                    content: &response.content,
                    tool_calls: Some(&calls),
                    ..Default::default()
                },
            )?;
            if !emit(&json!({"type": "assistant", "message": assistant})) {
                return Err("client disconnected".to_string());
            }

            for call in calls {
                if cancel.load(Ordering::Relaxed) {
                    return Err("aborted".to_string());
                }
                if !emit(&json!({
                    "type": "tool_call",
                    "id": call.id,
                    "name": call.name,
                    "arguments": call.arguments,
                })) {
                    return Err("client disconnected".to_string());
                }
                if let Err(retry_after_ms) = self.limiter.check(
                    &format!("tools:{username}"),
                    self.limits.tool_calls_per_minute,
                    60_000,
                    now_ms().max(0) as u64,
                ) {
                    self.store.audit_best_effort(
                        username,
                        "tool",
                        &format!("{} rate-limited", call.name),
                        None,
                    );
                    let output =
                        format!("Error: tool rate limit exceeded; retry in {retry_after_ms} ms");
                    let tool_message = self.store.add_message(
                        &session.id,
                        username,
                        NewMessage {
                            role: "tool",
                            content: &output,
                            tool_call_id: Some(&call.id),
                            name: Some(&call.name),
                            ..Default::default()
                        },
                    )?;
                    if !emit(&json!({
                        "type": "tool_result",
                        "id": call.id,
                        "name": call.name,
                        "ok": false,
                        "output": output,
                        "message": tool_message,
                    })) {
                        return Err("client disconnected".to_string());
                    }
                    continue;
                }
                let started = Instant::now();
                let result =
                    execute_tool(&self.sandbox, username, &call.name, &call.arguments, cancel);
                let (ok, output) = match result {
                    Ok(output) => (true, output),
                    Err(error) => (false, format!("Error: {error}")),
                };
                self.store.audit_best_effort(
                    username,
                    "tool",
                    &format!("{} ok={ok} {}ms", call.name, started.elapsed().as_millis()),
                    None,
                );
                let tool_message = self.store.add_message(
                    &session.id,
                    username,
                    NewMessage {
                        role: "tool",
                        content: &output,
                        tool_call_id: Some(&call.id),
                        name: Some(&call.name),
                        ..Default::default()
                    },
                )?;
                if !emit(&json!({
                    "type": "tool_result",
                    "id": call.id,
                    "name": call.name,
                    "ok": ok,
                    "output": output,
                    "message": tool_message,
                })) {
                    return Err("client disconnected".to_string());
                }
            }
        }

        let limit_message = self.store.add_message(
            &session.id,
            username,
            NewMessage {
                role: "assistant",
                content: &format!(
                    "Stopped after the configured maximum of {} tool steps.",
                    self.config.max_steps
                ),
                ..Default::default()
            },
        )?;
        if !emit(&json!({"type": "assistant", "message": limit_message})) {
            return Err("client disconnected".to_string());
        }
        emit(&json!({"type": "done", "steps": self.config.max_steps}));
        Ok(limit_message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ToolCall;

    #[test]
    fn provider_messages_keep_tool_pairs() {
        let history = vec![
            Message {
                id: 1,
                role: "user".to_string(),
                content: "hi".to_string(),
                tool_calls: None,
                tool_call_id: None,
                name: None,
                created_at: 0,
            },
            Message {
                id: 2,
                role: "assistant".to_string(),
                content: String::new(),
                tool_calls: Some(vec![ToolCall {
                    id: "call_1".to_string(),
                    name: "shell".to_string(),
                    arguments: json!({"command": "pwd"}),
                }]),
                tool_call_id: None,
                name: None,
                created_at: 0,
            },
            Message {
                id: 3,
                role: "tool".to_string(),
                content: "/workspace".to_string(),
                tool_calls: None,
                tool_call_id: Some("call_1".to_string()),
                name: Some("shell".to_string()),
                created_at: 0,
            },
        ];
        let messages = to_provider_messages(&history);
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[1]["tool_calls"][0]["function"]["name"], "shell");
        assert_eq!(messages[2]["tool_call_id"], "call_1");
    }
}
