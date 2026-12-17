//! Stdio/HTTP transport and the live JSON-RPC connection, split out
//! of `mcp.rs` (ratchet file-size) without behaviour change.

use super::{McpTool, PrincipalHeaders, SandboxUser};
use crate::config::{McpAuthConfig, McpServerConfig};
use crate::mcp_errors::{map_send_error, sanitized_wire_error};
use crate::sandbox::{SandboxChild, SANDBOX_UNAVAILABLE_PREFIX};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

enum StdioChild {
    Trusted(Child),
    Sandboxed(SandboxChild),
}

impl StdioChild {
    fn terminate(&mut self) {
        match self {
            StdioChild::Trusted(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            StdioChild::Sandboxed(child) => child.terminate(),
        }
    }
}

pub(super) struct StdioProcess {
    child: StdioChild,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl StdioProcess {
    fn terminate(&mut self) {
        self.child.terminate();
    }
}

fn spawn_line_reader(stdout: ChildStdout) -> mpsc::Receiver<String> {
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

pub(super) enum Transport {
    Stdio(StdioProcess),
    Http {
        url: String,
        agent: ureq::Agent,
        /// Static credential header (`Authorization: Bearer …`, a raw
        /// `Authorization` value, or a custom header) from the operator
        /// config (#62); sent on every request, never logged or returned.
        auth: Option<(String, String)>,
        /// User-owned server (#103): SSRF-hardened resolver, no redirects,
        /// no proxy env and a bounded response body.
        hardened: bool,
    },
}

fn http_transport(config: &McpServerConfig, timeout: Duration) -> Result<Transport, String> {
    let hardened = config.hardened_egress;
    let url = config.url.clone().unwrap_or_default();
    let agent = if hardened {
        // Revalidate at connect time. The fixed error never contains the URL.
        let target = crate::mcp_egress::validate_url(&url)?;
        crate::mcp_egress::agent_for(&target, timeout)
    } else {
        ureq::AgentBuilder::new().timeout(timeout).build()
    };
    Ok(Transport::Http {
        url,
        agent,
        auth: config.auth.as_ref().and_then(McpAuthConfig::header),
        hardened,
    })
}

pub(super) struct Connection {
    pub(super) transport: Transport,
    next_id: u64,
    timeout: Duration,
    /// Streamable HTTP servers return this on `initialize` and expect it on
    /// every subsequent request.
    pub(super) session_id: Option<String>,
    /// Negotiated protocol version from the server's `initialize` result.
    pub(super) protocol_version: String,
    /// True only for HTTP servers that negotiated >= 2026-07-28 and declared
    /// the events extension. Stdio never gets event support.
    pub(super) events_capable: bool,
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
pub(super) fn result_from(text: &str, id: u64) -> Result<Value, String> {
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
    pub(super) fn start(
        config: &McpServerConfig,
        timeout: Duration,
        events_enabled: bool,
        sandbox_user: Option<&SandboxUser>,
    ) -> Result<(Self, Vec<McpTool>), String> {
        let transport = match (&config.url, &config.command) {
            (Some(_), None) => {
                if config.sandbox {
                    return Err(format!(
                        "{SANDBOX_UNAVAILABLE_PREFIX}MCP server {} cannot sandbox an HTTP transport",
                        config.name
                    ));
                }
                http_transport(config, timeout)?
            }
            (None, Some(command)) if config.sandbox => {
                let Some(user) = sandbox_user else {
                    return Err(format!(
                        "{SANDBOX_UNAVAILABLE_PREFIX}MCP server {} needs a user/session sandbox",
                        config.name
                    ));
                };
                let mut argv = Vec::with_capacity(config.args.len() + 1);
                argv.push(command.clone());
                argv.extend(config.args.iter().cloned());
                let mut spawned = user.sandbox.spawn_sandboxed(
                    &user.username,
                    &argv,
                    &config.env,
                    &config.sandbox_env,
                    config.sandbox_allow_network,
                )?;
                let stdin = spawned.take_stdin().ok_or_else(|| {
                    format!(
                        "{SANDBOX_UNAVAILABLE_PREFIX}MCP server {} has no stdin",
                        config.name
                    )
                })?;
                let stdout = spawned.take_stdout().ok_or_else(|| {
                    format!(
                        "{SANDBOX_UNAVAILABLE_PREFIX}MCP server {} has no stdout",
                        config.name
                    )
                })?;
                let lines = spawn_line_reader(stdout);
                Transport::Stdio(StdioProcess {
                    child: StdioChild::Sandboxed(spawned),
                    stdin,
                    lines,
                })
            }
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
                let lines = spawn_line_reader(stdout);
                Transport::Stdio(StdioProcess {
                    child: StdioChild::Trusted(child),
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
                    Some(_) => http_transport(config, timeout)?,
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
                None,
            ) {
                Ok(value) => value,
                Err(_) if index < last => continue,
                Err(error) => {
                    return Err(format!(
                        "MCP {} initialize failed: {}",
                        config.name,
                        sanitized_wire_error(&error)
                    ))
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
                        "MCP {} initialized notification failed: {}",
                        config.name,
                        sanitized_wire_error(&error)
                    )
                })?;
            let listed = connection
                .request("tools/list", json!({}), None, None)
                .map_err(|error| {
                    format!(
                        "MCP {} tools/list failed: {}",
                        config.name,
                        sanitized_wire_error(&error)
                    )
                })?;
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
            Transport::Http {
                url,
                agent,
                auth,
                hardened: _,
            } => {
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

    pub(super) fn request(
        &mut self,
        method: &str,
        params: Value,
        cancel: Option<&Arc<AtomicBool>>,
        principal: Option<&PrincipalHeaders>,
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
            Transport::Http {
                url,
                agent,
                auth,
                hardened,
            } => {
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
                if method == "tools/call" {
                    if let Some(headers) = principal {
                        request = request.set("x-hans-user", headers.username.as_str());
                        if let Some(session_id) = &headers.session_id {
                            request = request.set("x-hans-session", session_id.as_str());
                        }
                        request = request
                            .set(
                                "x-hans-assertion-ts",
                                headers.timestamp.to_string().as_str(),
                            )
                            .set("x-hans-assertion", headers.assertion.as_str());
                    }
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
                let text = if *hardened {
                    crate::mcp_egress::read_capped(response)?
                } else {
                    response.into_string().map_err(|error| {
                        format!(
                            "MCP {method} body failed: {}",
                            sanitized_wire_error(&error.to_string())
                        )
                    })?
                };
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
            stdio.terminate();
        }
    }
}

pub(super) fn parse_tools(server: &str, value: &Value) -> Vec<McpTool> {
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

pub(super) fn flatten_result(value: &Value) -> String {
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
