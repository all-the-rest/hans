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

use crate::config::{McpAuthConfig, McpConfig, McpServerConfig};
use crate::mcp_errors::map_send_error;
pub use crate::mcp_errors::{classify_probe_error, AUTH_REQUIRED};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const PREFIX: &str = "mcp__";

#[derive(Clone, Debug)]
pub struct McpTool {
    pub server: String,
    pub name: String,
    pub description: String,
    pub schema: Value,
    /// Server-supplied `annotations` object (or `null`); the only input
    /// to classification (#63 honesty rule, see `mcp_policy_store`).
    pub annotations: Value,
}

impl McpTool {
    pub fn full_name(&self) -> String {
        format!("{PREFIX}{}__{}", self.server, self.name)
    }

    pub fn classification(&self) -> &'static str {
        crate::mcp_policy_store::classify(&self.annotations)
    }
}

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

enum Transport {
    Stdio(StdioProcess),
    Http {
        url: String,
        agent: ureq::Agent,
        /// Static credential header (`Authorization: Bearer …`, a raw
        /// `Authorization` value, or a custom header) from the operator
        /// config (#62); sent on every request, never logged or returned.
        auth: Option<(String, String)>,
    },
}

fn http_transport(config: &McpServerConfig, timeout: Duration) -> Transport {
    Transport::Http {
        url: config.url.clone().unwrap_or_default(),
        agent: ureq::AgentBuilder::new().timeout(timeout).build(),
        auth: config.auth.as_ref().and_then(McpAuthConfig::header),
    }
}

struct Connection {
    transport: Transport,
    next_id: u64,
    timeout: Duration,
    /// Streamable HTTP servers return this on `initialize` and expect it on
    /// every subsequent request.
    session_id: Option<String>,
    /// Negotiated protocol version from the server's `initialize` result.
    protocol_version: String,
    /// True only for HTTP servers that negotiated >= 2026-07-28 and declared
    /// the events extension. Stdio never gets event support.
    events_capable: bool,
}

impl Connection {
    fn modern(&self) -> bool {
        crate::mcp_events::version_at_least(
            &self.protocol_version,
            crate::mcp_events::EVENTS_PROTOCOL_VERSION,
        )
    }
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
    fn start(
        config: &McpServerConfig,
        timeout: Duration,
        events_enabled: bool,
    ) -> Result<(Self, Vec<McpTool>), String> {
        let transport = match (&config.url, &config.command) {
            (Some(_), None) => http_transport(config, timeout),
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
        // Modern negotiation is offered ONLY when event support is enabled
        // (automations gate). Disabled/stdio/default = byte-identical legacy
        // handshake. When enabled and modern initialize fails, retry once
        // with a fresh legacy connection (strict legacy servers that reject
        // the unknown protocol version must keep serving tools).
        let http = matches!(transport, Transport::Http { .. });
        let modern_offer = http && events_enabled;
        let modern_caps = json!({"extensions": {crate::mcp_events::EVENTS_EXTENSION: {}}});
        let offers: Vec<(&str, Value)> = if modern_offer {
            vec![
                (crate::mcp_events::EVENTS_PROTOCOL_VERSION, modern_caps),
                ("2024-11-05", json!({})),
            ]
        } else {
            vec![("2024-11-05", json!({}))]
        };
        let last = offers.len() - 1;
        let mut transport_opt = Some(transport);
        for (index, (offered_version, offered_capabilities)) in offers.into_iter().enumerate() {
            let fresh = match transport_opt.take() {
                Some(existing) => existing,
                None => match &config.url {
                    Some(_) => http_transport(config, timeout),
                    None => {
                        return Err(format!(
                            "MCP {} initialize failed: no transport",
                            config.name
                        ))
                    }
                },
            };
            let mut connection = Self {
                transport: fresh,
                next_id: 1,
                timeout,
                session_id: None,
                protocol_version: "2024-11-05".to_string(),
                events_capable: false,
            };
            let initialized = match connection.request(
                "initialize",
                json!({
                    "protocolVersion": offered_version,
                    "capabilities": offered_capabilities,
                    "clientInfo": {"name": "hans", "version": env!("CARGO_PKG_VERSION")}
                }),
                None,
            ) {
                Ok(value) => value,
                Err(_) if index < last => continue,
                Err(error) => {
                    return Err(format!("MCP {} initialize failed: {error}", config.name))
                }
            };
            connection.protocol_version = initialized
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05")
                .to_string();
            let server_capabilities = initialized
                .get("capabilities")
                .cloned()
                .unwrap_or(Value::Null);
            connection.events_capable = crate::mcp_events::is_events_capable(
                http && modern_offer,
                &connection.protocol_version,
                &server_capabilities,
            );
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
            return Ok((connection, tools));
        }
        unreachable!("at least one handshake offer")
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
            Transport::Http { url, agent, auth } => {
                let mut request = agent
                    .post(url.as_str())
                    .set("content-type", "application/json")
                    .set("accept", "application/json, text/event-stream");
                if let Some((name, value)) = auth {
                    request = request.set(name.as_str(), value.as_str());
                }
                if let Some(session) = &self.session_id {
                    request = request.set("Mcp-Session-Id", session);
                }
                if self.modern() {
                    request = request
                        .set("MCP-Protocol-Version", &self.protocol_version)
                        .set("Mcp-Method", method);
                }
                request
                    .send_string(&payload.to_string())
                    .map_err(|error| map_send_error(method, error))?;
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
            Transport::Http { url, agent, auth } => {
                if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    return Err("MCP call aborted".to_string());
                }
                let (url, agent, auth) = (url.clone(), agent.clone(), auth.clone());
                let mut request = agent
                    .post(&url)
                    .set("content-type", "application/json")
                    .set("accept", "application/json, text/event-stream");
                if let Some((name, value)) = &auth {
                    request = request.set(name.as_str(), value.as_str());
                }
                if let Some(session) = &self.session_id {
                    request = request.set("Mcp-Session-Id", session);
                }
                if self.modern() {
                    request = request
                        .set("MCP-Protocol-Version", &self.protocol_version)
                        .set("Mcp-Method", method);
                    if method == "tools/call" {
                        if let Some(name) = params.get("name").and_then(Value::as_str) {
                            request = request.set("Mcp-Name", name);
                        }
                    }
                }
                let response = request
                    .send_string(&payload.to_string())
                    .map_err(|error| map_send_error(method, error))?;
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
        .take(crate::mcp_policy_store::MAX_TOOLS_PER_SERVER)
        .filter_map(|tool| {
            let name = tool.get("name").and_then(Value::as_str)?.to_string();
            if name.is_empty() || name.chars().count() > 256 {
                return None;
            }
            let description: String = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("MCP tool")
                .chars()
                .take(crate::mcp_policy_store::MAX_DESCRIPTION_CHARS)
                .collect();
            let raw_schema = tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            let schema = if raw_schema.to_string().len() > crate::mcp_policy_store::MAX_SCHEMA_BYTES
            {
                json!({"type": "object", "properties": {}, "_truncated": true})
            } else {
                raw_schema
            };
            Some(McpTool {
                server: server.to_string(),
                name,
                description,
                schema,
                annotations: tool.get("annotations").cloned().unwrap_or(Value::Null),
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

pub(crate) struct Server {
    config: McpServerConfig,
    events_enabled: bool,
    /// Runtime-only disconnect (#58): reset on restart, never persisted.
    /// Checked before `ensure` everywhere so a disabled server never
    /// resurrects on a tool lookup or call.
    disabled: AtomicBool,
    /// Set when the last handshake failed with HTTP 401/403 (#62): the
    /// inventory reports `needs_auth` until a connect/reconnect succeeds.
    needs_auth: AtomicBool,
    connection: Mutex<Option<Connection>>,
    tools: Mutex<Vec<McpTool>>,
    /// Cached `events/list` result for the current connection; cleared
    /// whenever the connection is (re)started or invalidated.
    events_cache: Mutex<Option<Arc<Vec<crate::mcp_events::EventType>>>>,
    events_unsupported: Mutex<Vec<String>>,
    /// Single-flight lock for `events/list` fetches (separate from cache).
    events_fetch: Mutex<()>,
    warned: Mutex<bool>,
    backoff: Mutex<Backoff>,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerInfo {
    pub name: String,
    pub protocol_version: Option<String>,
    pub events_capable: bool,
    pub permission: Option<String>,
    pub connected: bool,
    /// Deterministic runtime status: `disabled`, `ready`, `needs_auth`
    /// (last handshake failed 401/403, #62), `backing-off`, `failed`
    /// (a previous start warned) or `starting`.
    pub status: String,
    pub disabled: bool,
    /// Configured description for the sanitized inventory (#62); never a
    /// command, url or credential.
    pub description: Option<String>,
}

impl Server {
    fn new(config: McpServerConfig, events_enabled: bool) -> Self {
        Self {
            config,
            events_enabled,
            disabled: AtomicBool::new(false),
            needs_auth: AtomicBool::new(false),
            connection: Mutex::new(None),
            tools: Mutex::new(Vec::new()),
            events_cache: Mutex::new(None),
            events_unsupported: Mutex::new(Vec::new()),
            events_fetch: Mutex::new(()),
            warned: Mutex::new(false),
            backoff: Mutex::new(Backoff::default()),
        }
    }

    fn clear_events_cache(&self) {
        *self.events_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn cached_events(&self) -> Option<Arc<Vec<crate::mcp_events::EventType>>> {
        self.events_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn unsupported_events(&self) -> Vec<String> {
        self.events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    /// Snapshot of negotiated state without holding the lock afterwards.
    fn info(&self) -> McpServerInfo {
        let disabled = self.is_disabled();
        let guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        let (protocol_version, events_capable, connected) = match guard.as_ref() {
            Some(connection) if !disabled => (
                Some(connection.protocol_version.clone()),
                connection.events_capable,
                true,
            ),
            _ => (None, false, false),
        };
        let status = if disabled {
            "disabled"
        } else if connected {
            "ready"
        } else if self.needs_auth.load(Ordering::Relaxed) {
            "needs_auth"
        } else if self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooling_down()
        {
            "backing-off"
        } else if *self.warned.lock().unwrap_or_else(|e| e.into_inner()) {
            "failed"
        } else {
            "starting"
        };
        McpServerInfo {
            name: self.config.name.clone(),
            protocol_version,
            events_capable,
            permission: self.config.permission.clone(),
            connected,
            status: status.to_string(),
            disabled,
            description: self.config.description.clone(),
        }
    }

    /// Tool (name, description) pairs for the sanitized inventory. Empty
    /// unless connected, so stale tools of a dead/disabled server never show.
    fn tool_infos(&self) -> Vec<(String, String)> {
        if self.is_disabled() || !self.info().connected {
            return Vec::new();
        }
        self.tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|tool| (tool.name.clone(), tool.description.clone()))
            .collect()
    }

    /// Live tools of the current connection (empty unless connected).
    pub(crate) fn live_tools(&self) -> Vec<McpTool> {
        if self.is_disabled() || !self.info().connected {
            return Vec::new();
        }
        self.tools.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Force a fresh handshake + `tools/list` (#63 refresh/reconnect):
    /// drops the connection (waiting out any in-flight RPC) and re-ensures.
    fn force_reconnect(&self, timeout: Duration) -> Result<(), String> {
        self.disabled.store(false, Ordering::Relaxed);
        self.needs_auth.store(false, Ordering::Relaxed);
        *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
        *self.warned.lock().unwrap_or_else(|e| e.into_inner()) = false;
        let old = {
            let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        drop(old);
        *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = Vec::new();
        self.clear_events_cache();
        self.ensure(timeout)
    }

    /// Runtime connect/disconnect (#58). Disabling sets the flag first, then
    /// takes the connection: an in-flight RPC holds the connection mutex, so
    /// taking it waits for that call to finish (documented semantics) and
    /// dropping the connection kills a stdio child. Backoff is kept on
    /// disable; enabling resets backoff/warned state and tries to reconnect,
    /// with any failure reflected in `info().status`, never as an error here.
    fn set_enabled(&self, enabled: bool, timeout: Duration) -> McpServerInfo {
        if enabled {
            self.disabled.store(false, Ordering::Relaxed);
            self.needs_auth.store(false, Ordering::Relaxed);
            *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
            *self.warned.lock().unwrap_or_else(|e| e.into_inner()) = false;
            let _ = self.ensure(timeout);
        } else {
            self.disabled.store(true, Ordering::Relaxed);
            let old = {
                let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            drop(old);
            *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = Vec::new();
            self.clear_events_cache();
        }
        self.info()
    }

    fn invalidate(&self) {
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_events_cache();
        self.record_failure();
    }

    /// One JSON-RPC request against the live connection. Used for
    /// `events/list`; a failure invalidates the connection like `call` does.
    fn request_value(
        &self,
        method: &str,
        params: Value,
        cancel: &Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<Value, String> {
        self.ensure(timeout)?;
        let result = {
            let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            let connection = guard
                .as_mut()
                .ok_or_else(|| format!("MCP server {} is not running", self.config.name))?;
            connection.request(method, params, Some(cancel))
        };
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                // Application-level JSON-RPC errors (`events/list` rejected)
                // must not invalidate the shared tool connection or trigger
                // backoff for tools; only transport failures do.
                if error != "MCP call aborted" && !error.starts_with("MCP error:") {
                    self.invalidate();
                }
                Err(error)
            }
        }
    }

    /// Paginated `events/list`, cached per connection until forced refresh.
    /// Single-flight: concurrent callers share one fetch (fetch lock held
    /// only across the fetch; cache lock is separate and brief).
    fn list_events(
        &self,
        timeout: Duration,
        force: bool,
    ) -> Result<Vec<crate::mcp_events::EventType>, String> {
        Ok((*self.list_events_arc(timeout, force)?).clone())
    }

    fn list_events_arc(
        &self,
        timeout: Duration,
        force: bool,
    ) -> Result<Arc<Vec<crate::mcp_events::EventType>>, String> {
        if !force {
            if let Some(cached) = self.cached_events() {
                return Ok(cached);
            }
        }
        let _fetch = self.events_fetch.lock().unwrap_or_else(|e| e.into_inner());
        if !force {
            if let Some(cached) = self.cached_events() {
                return Ok(cached);
            }
        }
        self.ensure(timeout)?;
        if !self.info().events_capable {
            return Err(format!(
                "MCP server {} offers no push events",
                self.config.name
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let mut all = Vec::new();
        let mut unsupported: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut finished = false;
        for _ in 0..100 {
            let mut params = json!({});
            if let Some(cursor) = &cursor {
                params["cursor"] = json!(cursor);
            }
            let page = self.request_value("events/list", params, &cancel, timeout)?;
            let (mut types, mut skipped) = crate::mcp_events::parse_event_types_detailed(&page)?;
            unsupported.append(&mut skipped);
            all.append(&mut types);
            let next = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_string);
            match next {
                None => {
                    finished = true;
                    break;
                }
                Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                    return Err(format!(
                        "MCP server {} repeated an events/list cursor",
                        self.config.name
                    ))
                }
                Some(next) => cursor = Some(next),
            }
        }
        if !finished {
            return Err(format!(
                "MCP server {} exceeded 100 events/list pages",
                self.config.name
            ));
        }
        let shared = Arc::new(all);
        *self.events_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.clone());
        *self
            .events_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = unsupported;
        Ok(shared)
    }

    /// Clone the HTTP endpoint facts a listener thread needs, without holding
    /// the connection mutex across the long-lived stream.
    fn stream_endpoint(
        &self,
        timeout: Duration,
    ) -> Result<crate::mcp_events::StreamEndpoint, String> {
        self.ensure(timeout)?;
        let guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        let connection = guard
            .as_ref()
            .ok_or_else(|| format!("MCP server {} is not running", self.config.name))?;
        if !connection.events_capable {
            return Err(format!(
                "MCP server {} offers no push events",
                self.config.name
            ));
        }
        match &connection.transport {
            Transport::Http { url, .. } => Ok(crate::mcp_events::StreamEndpoint {
                url: url.clone(),
                session_id: connection.session_id.clone(),
                protocol_version: connection.protocol_version.clone(),
            }),
            Transport::Stdio(_) => Err(format!(
                "MCP server {} offers no push events (stdio)",
                self.config.name
            )),
        }
    }

    fn record_failure(&self) {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure();
    }

    pub(crate) fn ensure(&self, timeout: Duration) -> Result<(), String> {
        if self.is_disabled() {
            return Err(format!("MCP server {} is disconnected", self.config.name));
        }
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
        match Connection::start(&self.config, timeout, self.events_enabled) {
            Ok((started, tools)) => {
                *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = tools;
                *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Backoff::default();
                self.needs_auth.store(false, Ordering::Relaxed);
                self.clear_events_cache();
                *connection = Some(started);
                Ok(())
            }
            Err(error) => {
                drop(connection);
                if error.contains(AUTH_REQUIRED) {
                    self.needs_auth.store(true, Ordering::Relaxed);
                }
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

    pub(crate) fn call(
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
                    self.invalidate();
                }
                Err(error)
            }
        }
    }
}

/// Result of a bounded probe handshake (#62 `…/:name/test`): negotiated
/// protocol version plus the discovered tool names (raw; callers sanitize).
#[derive(Clone, Debug)]
pub struct McpProbe {
    pub protocol_version: String,
    pub tools: Vec<String>,
}

pub struct McpManager {
    /// `Arc<Server>` entries behind a lock so the #62 admin routes can add
    /// and remove servers at runtime. Methods clone the `Arc` and release
    /// the lock before any network work, preserving the previous
    /// per-server concurrency semantics.
    servers: RwLock<Vec<Arc<Server>>>,
    allow: RwLock<BTreeMap<String, Vec<String>>>,
    pub(crate) timeout: Duration,
    events_enabled: bool,
    /// Per-tool policy store (#63), attached by `App::create`; `None`
    /// keeps the legacy standalone-manager behaviour (no snapshot gate).
    pub(crate) tool_policy: RwLock<Option<crate::mcp_policy_gate::PolicyAttach>>,
}

impl McpManager {
    /// Legacy-compatible constructor: event negotiation is OFF, so HTTP
    /// servers see the byte-identical legacy handshake as before #48.
    pub fn new(config: &McpConfig) -> Self {
        Self::with_events_enabled(config, false)
    }

    /// `events_enabled` must mirror `automations.enabled`: only then do
    /// HTTP servers get the modern offer (with legacy retry on failure).
    pub fn with_events_enabled(config: &McpConfig, events_enabled: bool) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms.max(1000));
        let servers: Vec<Arc<Server>> = config
            .servers
            .iter()
            .cloned()
            .map(|server| Arc::new(Server::new(server, events_enabled)))
            .collect();
        // Lifecycle per issue #9: start every configured server with the Hans
        // process. A broken server is logged once and retried later with
        // backoff; it never prevents Hans from starting.
        for server in &servers {
            let _ = server.ensure(timeout);
        }
        Self {
            servers: RwLock::new(servers),
            allow: RwLock::new(config.agents.clone()),
            timeout,
            events_enabled,
            tool_policy: RwLock::new(None),
        }
    }

    pub fn events_enabled(&self) -> bool {
        self.events_enabled
    }

    pub fn empty() -> Self {
        Self {
            servers: RwLock::new(Vec::new()),
            allow: RwLock::new(BTreeMap::new()),
            timeout: Duration::from_secs(30),
            events_enabled: false,
            tool_policy: RwLock::new(None),
        }
    }

    fn allowed(&self, agent: &str, server: &str) -> bool {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(agent)
            .is_some_and(|servers| servers.iter().any(|name| name == server))
    }

    pub(crate) fn server(&self, name: &str) -> Option<Arc<Server>> {
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|server| server.config.name == name)
            .cloned()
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
        let Some(names) = self
            .allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(agent)
            .cloned()
        else {
            return Vec::new();
        };
        let mut definitions = Vec::new();
        for name in &names {
            let Some(server) = self.server(name) else {
                continue;
            };
            if !self.may_use(&server, permissions) || server.is_disabled() {
                continue;
            }
            if server.ensure(self.timeout).is_err() {
                continue;
            }
            self.sync_tool_policy(name);
            let tools = server.tools.lock().unwrap_or_else(|e| e.into_inner());
            for tool in tools.iter() {
                if !self.tool_offered(name, &tool.name) {
                    continue;
                }
                if agent == "plan"
                    && !self.plan_mcp_allowed(name, &tool.name, Some(tool.classification()))
                {
                    continue;
                }
                definitions.push(crate::mcp_policy_gate::scrubbed_tool_definition(
                    &server.config,
                    &tool.full_name(),
                    &format!("{} (MCP server {})", tool.description, tool.server),
                    &tool.schema,
                ));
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
        if !self.may_use(&server, permissions) {
            let required = server.config.permission.as_deref().unwrap_or("");
            return Err(format!(
                "MCP server {server_name} requires permission {required}"
            ));
        }
        if server.is_disabled() {
            return Err(format!("MCP server {server_name} is disconnected"));
        }
        self.sync_tool_policy(&server_name);
        self.check_tool_callable(&server_name, &tool)?;
        if agent == "plan" {
            let live = self
                .live_tools_for_policy(&server_name)
                .iter()
                .find(|candidate| candidate.name == tool)
                .map(|candidate| candidate.classification().to_string());
            if !self.plan_mcp_allowed(&server_name, &tool, live.as_deref()) {
                return Err("MCP tool is not available to the plan agent".to_string());
            }
        }
        let result = server.call(&tool, arguments, cancel, self.timeout);
        let secrets = crate::mcp_policy_gate::server_secrets(&server.config);
        match result {
            Ok(text) => Ok(crate::mcp_policy_store::scrub_text(
                text.chars().take(32 * 1024).collect::<String>().as_str(),
                &secrets,
            )
            .chars()
            .take(32 * 1024)
            .collect()),
            Err(error) => Err(crate::mcp_policy_store::scrub_text(&error, &secrets)),
        }
    }

    pub fn server_names(&self) -> Vec<String> {
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|server| server.config.name.clone())
            .collect()
    }

    /// Negotiated state for one server without forcing a reconnect.
    pub fn server_info(&self, name: &str) -> Option<McpServerInfo> {
        self.server(name).map(|server| server.info())
    }

    pub fn all_server_infos(&self) -> Vec<McpServerInfo> {
        self.servers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|server| server.info())
            .collect()
    }

    /// Runtime configuration snapshot for one server (admin routes only;
    /// contains credentials — never serialize this into a response).
    pub fn server_config(&self, name: &str) -> Option<McpServerConfig> {
        self.server(name).map(|server| server.config.clone())
    }

    /// Register a newly created server (#62). It starts runtime-disabled
    /// (the #58 toggle state, reset on restart) and is not connected until
    /// an admin connects it; `agents` names receive the allowlist entry.
    pub fn add_server(
        &self,
        config: McpServerConfig,
        agents: &[&str],
    ) -> Result<McpServerInfo, String> {
        let name = config.name.clone();
        let server = Arc::new(Server::new(config, self.events_enabled));
        server.set_enabled(false, self.timeout);
        {
            let mut servers = self.servers.write().unwrap_or_else(|e| e.into_inner());
            if servers.iter().any(|entry| entry.config.name == name) {
                return Err("MCP server already exists".to_string());
            }
            servers.push(server.clone());
        }
        {
            let mut allow = self.allow.write().unwrap_or_else(|e| e.into_inner());
            for agent in agents {
                let entry = allow.entry(agent.to_string()).or_default();
                if !entry.iter().any(|existing| existing == &name) {
                    entry.push(name.clone());
                }
            }
        }
        Ok(server.info())
    }

    /// Remove a server from the runtime registry and every agent allowlist
    /// (#62 delete). Dropping the last `Arc` disconnects/kills it.
    pub fn remove_server(&self, name: &str) -> bool {
        let removed = {
            let mut servers = self.servers.write().unwrap_or_else(|e| e.into_inner());
            let before = servers.len();
            servers.retain(|entry| entry.config.name != name);
            servers.len() != before
        };
        if removed {
            let mut allow = self.allow.write().unwrap_or_else(|e| e.into_inner());
            for list in allow.values_mut() {
                list.retain(|entry| entry != name);
            }
        }
        removed
    }

    /// Bounded temporary handshake (#62 test): `initialize` +
    /// `notifications/initialized` + `tools/list` against the configured
    /// server on a throwaway connection. Never touches the live
    /// connection, toggle, backoff or `needs_auth` state.
    pub fn probe_server(&self, name: &str) -> Result<McpProbe, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let timeout = self.timeout.min(Duration::from_secs(30));
        let (connection, tools) =
            Connection::start(&server.config, timeout, server.events_enabled)?;
        Ok(McpProbe {
            protocol_version: connection.protocol_version.clone(),
            tools: tools.into_iter().map(|tool| tool.name).collect(),
        })
    }

    /// Reconnect (#62): clear runtime failure state, enable, and retry the
    /// real handshake. On failure the fixed class (`authentication_failed`
    /// / `timeout` / `unavailable`) is returned and `needs_auth` reflects
    /// an auth failure in the inventory.
    pub fn reconnect_server(&self, name: &str) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        match server.force_reconnect(self.timeout) {
            Ok(()) => {
                self.sync_tool_policy(name);
                Ok(server.info())
            }
            Err(error) => Err(classify_probe_error(&error).to_string()),
        }
    }

    /// Attempt to (re)start one server and report its negotiated state.
    pub fn ensure_server(&self, name: &str) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.ensure(self.timeout)?;
        self.sync_tool_policy(name);
        Ok(server.info())
    }

    /// Runtime connect/disconnect (#58). Unknown names are the only error;
    /// a failed reconnect after enabling is reported via `status`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Result<McpServerInfo, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let info = server.set_enabled(enabled, self.timeout);
        if enabled {
            self.sync_tool_policy(name);
        }
        Ok(info)
    }

    /// Sanitized (name, description) tool pairs for the inventory endpoint.
    pub fn server_tool_infos(&self, name: &str) -> Vec<(String, String)> {
        self.server(name)
            .map(|server| server.tool_infos())
            .unwrap_or_default()
    }

    /// Configured agent ids whose allowlist includes this server.
    pub fn agents_for_server(&self, name: &str) -> Vec<String> {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, servers)| servers.iter().any(|server| server == name))
            .map(|(agent, _)| agent.clone())
            .collect()
    }

    /// Whether the role permissions pass this server's permission gate.
    /// `None` means the server does not exist.
    pub fn permission_allows(&self, name: &str, permissions: &[String]) -> Option<bool> {
        self.server(name)
            .map(|server| self.may_use(&server, permissions))
    }

    /// Pure allowlist + permission check (no network): `None` = unknown server.
    pub fn can_access(
        &self,
        agent: &str,
        server_name: &str,
        permissions: &[String],
    ) -> Option<bool> {
        let server = self.server(server_name)?;
        Some(self.allowed(agent, server_name) && self.may_use(&server, permissions))
    }

    /// Whether any configured agent has this server in its allowlist. The
    /// agent-less HTTP discovery endpoint uses this as its fail-closed gate.
    pub fn allowlisted_for_any_agent(&self, name: &str) -> bool {
        self.allow
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|servers| servers.iter().any(|server| server == name))
    }

    /// Cached (or freshly listed) event types for a capable server. Never
    /// calls `events/list` on a server that did not negotiate the extension.
    pub fn list_events(
        &self,
        name: &str,
        force: bool,
    ) -> Result<Vec<crate::mcp_events::EventType>, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.list_events(self.timeout, force)
    }

    pub fn list_events_arc(
        &self,
        name: &str,
        force: bool,
    ) -> Result<Arc<Vec<crate::mcp_events::EventType>>, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.list_events_arc(self.timeout, force)
    }

    /// Current payload schema for one event, freshly listed (`force`).
    /// Fail-closed: absent event, unsupported schema, or a server that
    /// offers no events all error — callers must not dispatch unvalidated.
    pub fn payload_schema_for(&self, server_name: &str, event: &str) -> Result<Value, String> {
        if !self.events_enabled {
            return Err(format!(
                "MCP server {server_name} offers no push events (events disabled)"
            ));
        }
        let server = self
            .server(server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        server.ensure(self.timeout)?;
        if !server.info().events_capable {
            return Err(format!("MCP server {server_name} offers no push events"));
        }
        let types = server.list_events_arc(self.timeout, true)?;
        if let Some(found) = types.iter().find(|candidate| candidate.name == event) {
            return Ok(found.payload_schema.clone());
        }
        if server.unsupported_events().iter().any(|name| name == event) {
            return Err(format!(
                "event {event} on MCP server {server_name} has an unsupported schema"
            ));
        }
        Err(format!(
            "event {event} on MCP server {server_name} is no longer available"
        ))
    }

    /// Endpoint facts for one listener thread; does not hold any lock.
    pub fn stream_endpoint(&self, name: &str) -> Result<crate::mcp_events::StreamEndpoint, String> {
        let server = self
            .server(name)
            .ok_or_else(|| format!("unknown MCP server: {name}"))?;
        server.stream_endpoint(self.timeout)
    }

    /// Fail-closed validation for an `event` automation trigger: the server
    /// must exist, be allowlisted for the session's agent, pass the owner's
    /// permission gate, offer push events, and the trigger args must match
    /// the event's input schema (strict subset, fail-closed).
    pub fn validate_event_trigger(
        &self,
        agent: &str,
        permissions: &[String],
        server_name: &str,
        event: &str,
        args: &Value,
    ) -> Result<crate::mcp_events::EventType, String> {
        let server = self
            .server(server_name)
            .ok_or_else(|| format!("unknown MCP server: {server_name}"))?;
        if !self.allowed(agent, server_name) {
            return Err(format!(
                "MCP server {server_name} is not available to the {agent} agent"
            ));
        }
        if !self.may_use(&server, permissions) {
            let required = server.config.permission.as_deref().unwrap_or("");
            return Err(format!(
                "MCP server {server_name} requires permission {required}"
            ));
        }
        server.ensure(self.timeout)?;
        if !server.info().events_capable {
            return Err(format!("MCP server {server_name} offers no push events"));
        }
        if !self.events_enabled {
            return Err(format!(
                "MCP server {server_name} offers no push events (events disabled)"
            ));
        }
        let types = server.list_events(self.timeout, false)?;
        let found = match types.into_iter().find(|candidate| candidate.name == event) {
            Some(found) => found,
            None => {
                if server.unsupported_events().iter().any(|name| name == event) {
                    return Err(format!(
                        "event {event} on MCP server {server_name} has an unsupported schema"
                    ));
                }
                return Err(format!("MCP server {server_name} has no event {event}"));
            }
        };
        if !found.delivery.iter().any(|kind| kind == "push") {
            return Err(format!(
                "event {event} on MCP server {server_name} does not offer push delivery"
            ));
        }
        crate::mcp_events::validate_schema(args, &found.input_schema).map_err(|error| {
            format!("event args do not match the inputSchema of {event}: {error}")
        })?;
        Ok(found)
    }
}

pub use crate::mcp_echo::echo_server;

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
