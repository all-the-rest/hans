//! Minimal MCP (Model Context Protocol) client for stdio and HTTP servers.
//!
//! MCP servers are configured by the operator and run as trusted helper
//! processes outside the per-user sandbox. That is a deliberate boundary: an
//! MCP tool can do more than `shell` inside a workspace, so agents only get the
//! servers listed for them and `plan` gets none by default.
//!
//! Stdio servers speak newline-delimited JSON-RPC 2.0; HTTP servers receive
//! JSON-RPC POSTs and may answer with JSON or SSE frames. Every configured
//! server is started with Hans and restarted with exponential backoff after a
//! failure. A broken server does not prevent Hans from starting; it only makes
//! its tools unavailable until the retry succeeds.

use crate::config::{McpConfig, McpServerConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const PREFIX: &str = "mcp__";

#[derive(Clone, Debug)]
pub struct McpTool {
    pub server: String,
    pub name: String,
    pub description: String,
    pub schema: Value,
}

impl McpTool {
    pub fn full_name(&self) -> String {
        format!("{PREFIX}{}__{}", self.server, self.name)
    }
}

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

enum Transport {
    Stdio(StdioProcess),
    Http { url: String, agent: ureq::Agent },
}

struct Connection {
    transport: Transport,
    next_id: u64,
    timeout: Duration,
    /// Streamable HTTP servers return this on `initialize` and expect it on
    /// every subsequent request.
    session_id: Option<String>,
}

/// Extract the JSON-RPC result with the expected id. Handles both plain JSON
/// and the SSE variant used by HTTP MCP servers (`data: {...}` frames).
fn result_from(text: &str, id: u64) -> Result<Value, String> {
    let trimmed = text.trim();
    let candidates: Vec<&str> = if trimmed.starts_with('{') {
        vec![trimmed]
    } else {
        trimmed
            .lines()
            .filter_map(|line| line.trim().strip_prefix("data:"))
            .map(str::trim)
            .collect()
    };
    for candidate in candidates {
        let Ok(value) = serde_json::from_str::<Value>(candidate) else {
            continue;
        };
        if value.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if let Some(error) = value.get("error") {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!("MCP error: {message}"));
        }
        return Ok(value.get("result").cloned().unwrap_or(Value::Null));
    }
    Err("MCP response has no matching JSON-RPC id".to_string())
}

impl Connection {
    fn start(config: &McpServerConfig, timeout: Duration) -> Result<(Self, Vec<McpTool>), String> {
        let transport = match (&config.url, &config.command) {
            (Some(url), None) => Transport::Http {
                url: url.clone(),
                agent: ureq::AgentBuilder::new().timeout(timeout).build(),
            },
            (None, Some(command)) => {
                let mut cmd = Command::new(command);
                cmd.args(&config.args)
                    // An MCP server is admin-configured and fully trusted. It
                    // inherits the server environment by design; do not put
                    // per-user data into it.
                    .envs(&config.env)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                let mut child = cmd
                    .spawn()
                    .map_err(|error| format!("cannot start MCP server {}: {error}", config.name))?;
                let stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| format!("MCP server {} has no stdin", config.name))?;
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| format!("MCP server {} has no stdout", config.name))?;
                let (sender, lines) = mpsc::channel();
                std::thread::spawn(move || {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines().map_while(Result::ok) {
                        if sender.send(line).is_err() {
                            break;
                        }
                    }
                });
                Transport::Stdio(StdioProcess {
                    child,
                    stdin,
                    lines,
                })
            }
            _ => {
                return Err(format!(
                    "MCP server {} needs exactly one of command or url",
                    config.name
                ))
            }
        };
        let mut connection = Self {
            transport,
            next_id: 1,
            timeout,
            session_id: None,
        };
        connection
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "hans", "version": env!("CARGO_PKG_VERSION")}
                }),
                None,
            )
            .map_err(|error| format!("MCP {} initialize failed: {error}", config.name))?;
        connection
            .notify("notifications/initialized", json!({}))
            .map_err(|error| {
                format!(
                    "MCP {} initialized notification failed: {error}",
                    config.name
                )
            })?;
        let listed = connection
            .request("tools/list", json!({}), None)
            .map_err(|error| format!("MCP {} tools/list failed: {error}", config.name))?;
        let tools = parse_tools(&config.name, &listed);
        Ok((connection, tools))
    }

    fn write_value(&mut self, value: &Value) -> Result<(), String> {
        let Transport::Stdio(stdio) = &mut self.transport else {
            return Ok(());
        };
        writeln!(stdio.stdin, "{value}").map_err(|error| format!("MCP write failed: {error}"))?;
        stdio
            .stdin
            .flush()
            .map_err(|error| format!("MCP flush failed: {error}"))
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        let payload = json!({"jsonrpc": "2.0", "method": method, "params": params});
        match &self.transport {
            Transport::Http { url, agent } => {
                let mut request = agent
                    .post(url.as_str())
                    .set("content-type", "application/json")
                    .set("accept", "application/json, text/event-stream");
                if let Some(session) = &self.session_id {
                    request = request.set("Mcp-Session-Id", session);
                }
                request
                    .send_string(&payload.to_string())
                    .map_err(|error| format!("MCP {method} failed: {error}"))?;
                Ok(())
            }
            Transport::Stdio(_) => self.write_value(&payload),
        }
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        match &self.transport {
            Transport::Http { url, agent } => {
                if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    return Err("MCP call aborted".to_string());
                }
                let (url, agent) = (url.clone(), agent.clone());
                let mut request = agent
                    .post(&url)
                    .set("content-type", "application/json")
                    .set("accept", "application/json, text/event-stream");
                if let Some(session) = &self.session_id {
                    request = request.set("Mcp-Session-Id", session);
                }
                let response = request
                    .send_string(&payload.to_string())
                    .map_err(|error| format!("MCP {method} failed: {error}"))?;
                if method == "initialize" {
                    self.session_id = response.header("Mcp-Session-Id").map(str::to_string);
                }
                let text = response
                    .into_string()
                    .map_err(|error| format!("MCP {method} body failed: {error}"))?;
                result_from(&text, id)
            }
            Transport::Stdio(_) => {
                self.write_value(&payload)?;
                let deadline = Instant::now() + self.timeout;
                loop {
                    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                        return Err("MCP call aborted".to_string());
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(format!("MCP {method} timed out"));
                    }
                    let Transport::Stdio(stdio) = &self.transport else {
                        unreachable!()
                    };
                    let slice = (deadline - now).min(Duration::from_millis(100));
                    match stdio.lines.recv_timeout(slice) {
                        Ok(line) => match result_from(&line, id) {
                            Ok(value) => return Ok(value),
                            // Notifications, progress messages and replies to
                            // earlier ids are normal on stdout; keep waiting.
                            Err(error) if error.contains("no matching JSON-RPC id") => continue,
                            Err(error) => return Err(error),
                        },
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => {
                            return Err("MCP server closed its stdout".to_string())
                        }
                    }
                }
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Transport::Stdio(stdio) = &mut self.transport {
            let _ = stdio.child.kill();
            let _ = stdio.child.wait();
        }
    }
}

fn parse_tools(server: &str, value: &Value) -> Vec<McpTool> {
    value
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tool| {
            let name = tool.get("name").and_then(Value::as_str)?.to_string();
            let description = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("MCP tool")
                .to_string();
            let schema = tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            Some(McpTool {
                server: server.to_string(),
                name,
                description,
                schema,
            })
        })
        .collect()
}

fn flatten_result(value: &Value) -> String {
    let mut parts = Vec::new();
    for item in value
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match item.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = item.get("text").and_then(Value::as_str) {
                    parts.push(text.to_string());
                }
            }
            Some(other) => parts.push(format!("[{other} content]")),
            None => {}
        }
    }
    if let Some(structured) = value.get("structuredContent") {
        parts.push(structured.to_string());
    }
    if parts.is_empty() {
        parts.push("(empty MCP result)".to_string());
    }
    let mut output = parts.join("\n");
    if value.get("isError").and_then(Value::as_bool) == Some(true) {
        output = format!("Error: {output}");
    }
    output
}

pub fn parse_full_name(full: &str) -> Option<(String, String)> {
    let rest = full.strip_prefix(PREFIX)?;
    let (server, tool) = rest.split_once("__")?;
    if server.is_empty() || tool.is_empty() {
        return None;
    }
    Some((server.to_string(), tool.to_string()))
}

#[derive(Default)]
struct Backoff {
    attempts: u32,
    next_retry: Option<Instant>,
}

impl Backoff {
    /// Exponential backoff, capped at 30 s, after a failed start or call.
    fn record_failure(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
        let shift = self.attempts.saturating_sub(1).min(6);
        let delay = Duration::from_millis(500u64 << shift).min(Duration::from_secs(30));
        self.next_retry = Some(Instant::now() + delay);
    }

    fn cooling_down(&self) -> bool {
        self.next_retry.is_some_and(|next| Instant::now() < next)
    }
}

struct Server {
    config: McpServerConfig,
    connection: Mutex<Option<Connection>>,
    tools: Mutex<Vec<McpTool>>,
    warned: Mutex<bool>,
    backoff: Mutex<Backoff>,
}

impl Server {
    fn new(config: McpServerConfig) -> Self {
        Self {
            config,
            connection: Mutex::new(None),
            tools: Mutex::new(Vec::new()),
            warned: Mutex::new(false),
            backoff: Mutex::new(Backoff::default()),
        }
    }

    fn record_failure(&self) {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure();
    }

    fn ensure(&self, timeout: Duration) -> Result<(), String> {
        if self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooling_down()
        {
            return Err(format!(
                "MCP server {} is cooling down after a failure",
                self.config.name
            ));
        }
        let mut connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        if connection.is_some() {
            return Ok(());
        }
        match Connection::start(&self.config, timeout) {
            Ok((started, tools)) => {
                *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = tools;
                *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
                *connection = Some(started);
                Ok(())
            }
            Err(error) => {
                drop(connection);
                self.record_failure();
                let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
                if !*warned {
                    *warned = true;
                    eprintln!("hans: MCP server {} unavailable: {error}", self.config.name);
                }
                Err(error)
            }
        }
    }

    fn call(
        &self,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<String, String> {
        self.ensure(timeout)?;
        let result = {
            let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            let connection = guard
                .as_mut()
                .ok_or_else(|| format!("MCP server {} is not running", self.config.name))?;
            connection.request(
                "tools/call",
                json!({"name": tool, "arguments": arguments}),
                Some(cancel),
            )
        };
        match result {
            Ok(value) => Ok(flatten_result(&value)),
            Err(error) => {
                // A deliberate client abort is not a server failure: do not
                // hide its tools behind a backoff for the next agent.
                if error != "MCP call aborted" {
                    // A dead child/HTTP error invalidates the cached connection;
                    // the next call restarts the server after backoff.
                    *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    self.record_failure();
                }
                Err(error)
            }
        }
    }
}

pub struct McpManager {
    servers: Vec<Server>,
    allow: BTreeMap<String, Vec<String>>,
    timeout: Duration,
}

impl McpManager {
    pub fn new(config: &McpConfig) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms.max(1000));
        let servers: Vec<Server> = config.servers.iter().cloned().map(Server::new).collect();
        // Lifecycle per issue #9: start every configured server with the Hans
        // process. A broken server is logged once and retried later with
        // backoff; it never prevents Hans from starting.
        for server in &servers {
            let _ = server.ensure(timeout);
        }
        Self {
            servers,
            allow: config.agents.clone(),
            timeout,
        }
    }

    pub fn empty() -> Self {
        Self {
            servers: Vec::new(),
            allow: BTreeMap::new(),
            timeout: Duration::from_secs(30),
        }
    }

    fn allowed(&self, agent: &str, server: &str) -> bool {
        self.allow
            .get(agent)
            .is_some_and(|servers| servers.iter().any(|name| name == server))
    }

    fn server(&self, name: &str) -> Option<&Server> {
        self.servers
            .iter()
            .find(|server| server.config.name == name)
    }

    /// Fail-closed role gate: a server without `permission` keeps the old
    /// behavior, while a gated server needs the exact permission or `"*"`.
    fn may_use(&self, server: &Server, permissions: &[String]) -> bool {
        match &server.config.permission {
            None => true,
            Some(required) => permissions
                .iter()
                .any(|granted| granted == "*" || granted == required),
        }
    }

    /// Tool definitions an agent may use. A server that is starting again
    /// after a failure is skipped until its backoff expires.
    pub fn tool_definitions(&self, agent: &str, permissions: &[String]) -> Vec<Value> {
        let Some(names) = self.allow.get(agent) else {
            return Vec::new();
        };
        let mut definitions = Vec::new();
        for name in names {
            let Some(server) = self.server(name) else {
                continue;
            };
            if !self.may_use(server, permissions) {
                continue;
            }
            if server.ensure(self.timeout).is_err() {
                continue;
            }
            let tools = server.tools.lock().unwrap_or_else(|e| e.into_inner());
            for tool in tools.iter() {
                definitions.push(json!({
                    "type": "function",
                    "function": {
                        "name": tool.full_name(),
                        "description": format!("{} (MCP server {})", tool.description, tool.server),
                        "parameters": tool.schema,
                    }
                }));
            }
        }
        definitions
    }

    pub fn call(
        &self,
        agent: &str,
        full_name: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        permissions: &[String],
    ) -> Result<String, String> {
        let (server_name, tool) = parse_full_name(full_name)
            .ok_or_else(|| format!("invalid MCP tool name: {full_name}"))?;
        if !self.allowed(agent, &server_name) {
            return Err(format!(
                "MCP server {server_name} is not available to the {agent} agent"
            ));
        }
        let server = self
            .server(&server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        if !self.may_use(server, permissions) {
            let required = server.config.permission.as_deref().unwrap_or("");
            return Err(format!(
                "MCP server {server_name} requires permission {required}"
            ));
        }
        server.call(&tool, arguments, cancel, self.timeout)
    }

    pub fn server_names(&self) -> Vec<&str> {
        self.servers
            .iter()
            .map(|server| server.config.name.as_str())
            .collect()
    }
}

/// Internal test helper: a tiny MCP server over stdio (`hans mcp-echo`).
pub fn echo_server() -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "hans-echo", "version": env!("CARGO_PKG_VERSION")}
            })),
            "notifications/initialized" => None,
            "tools/list" => Some(json!({
                "tools": [{
                    "name": "add",
                    "description": "Add two numbers (test MCP server)",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                        "required": ["a", "b"]
                    }
                }]
            })),
            "tools/call" => {
                let arguments = request.get("params").and_then(|p| p.get("arguments"));
                let a = arguments
                    .and_then(|a| a.get("a"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let b = arguments
                    .and_then(|a| a.get("b"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let text = if a.fract() == 0.0 && b.fract() == 0.0 {
                    format!("{}", (a + b) as i64)
                } else {
                    format!("{}", a + b)
                };
                Some(json!({"content": [{"type": "text", "text": text}]}))
            }
            _ => {
                if let Some(id) = id {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        json!({"jsonrpc": "2.0", "id": id,
                               "error": {"code": -32601, "message": "method not found"}})
                    );
                    let _ = stdout.flush();
                }
                continue;
            }
        };
        if let (Some(id), Some(result)) = (id, response) {
            let _ = writeln!(
                stdout,
                "{}",
                json!({"jsonrpc": "2.0", "id": id, "result": result})
            );
            let _ = stdout.flush();
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_round_trip_and_reject_junk() {
        let tool = McpTool {
            server: "echo".to_string(),
            name: "add".to_string(),
            description: String::new(),
            schema: json!({}),
        };
        assert_eq!(tool.full_name(), "mcp__echo__add");
        assert_eq!(
            parse_full_name("mcp__echo__add"),
            Some(("echo".to_string(), "add".to_string()))
        );
        assert_eq!(
            parse_full_name("mcp__echo__nested__name"),
            Some(("echo".to_string(), "nested__name".to_string()))
        );
        assert_eq!(parse_full_name("mcp__echo"), None);
        assert_eq!(parse_full_name("shell"), None);
    }

    #[test]
    fn results_are_flattened_and_errors_marked() {
        let text = flatten_result(&json!({
            "content": [{"type": "text", "text": "42"}]
        }));
        assert_eq!(text, "42");
        let error = flatten_result(&json!({
            "isError": true,
            "content": [{"type": "text", "text": "boom"}]
        }));
        assert_eq!(error, "Error: boom");
        assert_eq!(
            flatten_result(&json!({"content": []})),
            "(empty MCP result)"
        );
    }

    #[test]
    fn tools_are_parsed_with_schema() {
        let tools = parse_tools(
            "echo",
            &json!({"tools": [{
                "name": "add",
                "description": "Add",
                "inputSchema": {"type": "object"}
            }]}),
        );
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].full_name(), "mcp__echo__add");
        assert_eq!(tools[0].schema["type"], "object");
    }

    #[test]
    fn an_agent_without_allowlist_gets_no_tools() {
        let manager = McpManager::empty();
        assert!(manager.tool_definitions("general", &[]).is_empty());
        assert!(manager.server_names().is_empty());
    }
    #[test]
    fn sse_responses_are_parsed_by_id() {
        let sse =
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ok\":true}}\n\n";
        assert_eq!(result_from(sse, 9).unwrap()["ok"], true);
        assert!(result_from(sse, 8).is_err());
        assert_eq!(
            result_from("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":42}", 1).unwrap(),
            json!(42)
        );
    }

    /// Tiny HTTP MCP server: always advertises `add`, can be told to drop the
    /// next tools/call connection so the client has to recover.
    #[derive(Default)]
    struct HttpObservations {
        notifications: usize,
        session_header_seen: bool,
    }

    fn spawn_http_server(
        fail_call: Arc<AtomicBool>,
        observed: Arc<Mutex<HttpObservations>>,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buffer = [0u8; 4096];
                let mut data: Vec<u8> = Vec::new();
                let header_end = loop {
                    let read = stream.read(&mut buffer).unwrap_or(0);
                    if read == 0 {
                        break data.len();
                    }
                    data.extend_from_slice(&buffer[..read]);
                    if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let header = String::from_utf8_lossy(&data[..header_end]).to_string();
                let length = header
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while data.len() < header_end + length {
                    let read = stream.read(&mut buffer).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    data.extend_from_slice(&buffer[..read]);
                }
                let request: Value = serde_json::from_slice(
                    &data[header_end..header_end + length.min(data.len() - header_end)],
                )
                .unwrap_or(json!({}));
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if method == "tools/call" && fail_call.swap(false, Ordering::Relaxed) {
                    drop(stream);
                    continue;
                }
                {
                    let mut view = observed.lock().unwrap_or_else(|e| e.into_inner());
                    if method.starts_with("notifications/") {
                        view.notifications += 1;
                    }
                    if method == "tools/list" || method == "tools/call" {
                        view.session_header_seen |= header.lines().any(|line| {
                            line.to_ascii_lowercase()
                                .contains("mcp-session-id: hans-test-session")
                        });
                    }
                }
                let result = match method.as_str() {
                    "initialize" => json!({"protocolVersion": "2024-11-05", "capabilities": {}}),
                    "tools/list" => json!({"tools": [{
                        "name": "add",
                        "description": "Add two numbers",
                        "inputSchema": {"type": "object"}
                    }]}),
                    "tools/call" => json!({"content": [{"type": "text", "text": "42"}]}),
                    _ => json!({}),
                };
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": request.get("id").cloned().unwrap_or(Value::Null),
                    "result": result
                })
                .to_string();
                let session = if method == "initialize" {
                    "mcp-session-id: hans-test-session\r\n"
                } else {
                    ""
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{session}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        (url, handle)
    }

    fn http_config(url: &str) -> McpConfig {
        let mut agents = BTreeMap::new();
        agents.insert("general".to_string(), vec!["web".to_string()]);
        McpConfig {
            servers: vec![McpServerConfig {
                name: "web".to_string(),
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                url: Some(url.to_string()),
                permission: None,
            }],
            agents,
            timeout_ms: 2000,
        }
    }

    fn gated_http_config(url: &str) -> McpConfig {
        let mut config = http_config(url);
        config.servers[0].permission = Some("mcp:web".to_string());
        config
    }

    #[test]
    fn http_transport_lists_and_calls_tools() {
        let fail = Arc::new(AtomicBool::new(false));
        let (url, _server) = spawn_http_server(
            fail.clone(),
            Arc::new(Mutex::new(HttpObservations::default())),
        );
        let manager = McpManager::new(&http_config(&url));
        let definitions = manager.tool_definitions("general", &[]);
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
        let result = manager.call(
            "general",
            "mcp__web__add",
            &json!({"a": 19, "b": 23}),
            &Arc::new(AtomicBool::new(false)),
            &[],
        );
        assert_eq!(result.unwrap(), "42");
    }

    #[test]
    fn gated_server_hides_tools_and_rejects_calls_without_permission() {
        let fail = Arc::new(AtomicBool::new(false));
        let (url, _server) =
            spawn_http_server(fail, Arc::new(Mutex::new(HttpObservations::default())));
        let manager = McpManager::new(&gated_http_config(&url));
        let cancel = Arc::new(AtomicBool::new(false));

        assert!(manager.tool_definitions("general", &[]).is_empty());
        assert_eq!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &[])
                .unwrap_err(),
            "MCP server web requires permission mcp:web"
        );

        let granted = vec!["mcp:web".to_string()];
        let definitions = manager.tool_definitions("general", &granted);
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0]["function"]["name"], "mcp__web__add");
        assert_eq!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &granted)
                .unwrap(),
            "42"
        );
        let admin = vec!["*".to_string()];
        assert_eq!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &admin)
                .unwrap(),
            "42"
        );
    }

    #[test]
    fn a_crashed_server_reconnects_after_backoff() {
        let fail = Arc::new(AtomicBool::new(false));
        let (url, _server) = spawn_http_server(
            fail.clone(),
            Arc::new(Mutex::new(HttpObservations::default())),
        );
        let manager = McpManager::new(&http_config(&url));
        let cancel = Arc::new(AtomicBool::new(false));

        assert_eq!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &[])
                .unwrap(),
            "42"
        );
        fail.store(true, Ordering::Relaxed);
        assert!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &[])
                .is_err(),
            "dropped connection must fail"
        );
        // First failure backs off 500 ms; the retry must re-run initialize and
        // tools/list and succeed instead of offering stale tools forever.
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(
            manager
                .call("general", "mcp__web__add", &json!({}), &cancel, &[])
                .unwrap(),
            "42"
        );
    }
    #[test]
    fn http_handshake_sends_notification_and_session_id() {
        let fail = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(HttpObservations::default()));
        let (url, _server) = spawn_http_server(fail, observed.clone());
        let manager = McpManager::new(&http_config(&url));
        assert_eq!(manager.tool_definitions("general", &[]).len(), 1);
        assert_eq!(
            manager
                .call(
                    "general",
                    "mcp__web__add",
                    &json!({}),
                    &Arc::new(AtomicBool::new(false)),
                    &[],
                )
                .unwrap(),
            "42"
        );
        let view = observed.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(view.notifications, 1, "initialized notification on HTTP");
        assert!(view.session_header_seen, "Mcp-Session-Id is forwarded");
    }
}
