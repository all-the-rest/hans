//! MCP events (SEP-3415, protocol 2026-07-28): capability negotiation,
//! `events/list` discovery, the long-lived `events/stream` SSE client and a
//! strict-subset JSON Schema validator. Only HTTP servers participate; stdio
//! servers never negotiate the extension and never see `events/*` calls.
//!
//! Delivery is at-least-once. `x-mcp-header` arguments are intentionally not
//! mirrored as `Mcp-Param-*` headers in this slice.

use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const EVENTS_PROTOCOL_VERSION: &str = "2026-07-28";
pub const EVENTS_EXTENSION: &str = "io.modelcontextprotocol/events";
const STREAM_REQUEST_ID: u64 = 700_001;
const MAX_FRAME_BYTES: usize = 256 * 1024;
const DEFAULT_HEARTBEAT_MS: u64 = 30_000;

fn parse_date(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('-');
    let year: u64 = parts.next()?.parse().ok()?;
    let month: u64 = parts.next()?.parse().ok()?;
    let day: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || month == 0 || month > 12 || day == 0 || day > 31 {
        return None;
    }
    Some((year, month, day))
}

/// Date comparison of `YYYY-MM-DD` protocol versions. An unparseable version
/// is never "modern".
pub fn version_at_least(version: &str, minimum: &str) -> bool {
    match (parse_date(version), parse_date(minimum)) {
        (Some(left), Some(right)) => left >= right,
        _ => false,
    }
}

pub fn is_events_capable(is_http: bool, protocol_version: &str, capabilities: &Value) -> bool {
    is_http
        && version_at_least(protocol_version, EVENTS_PROTOCOL_VERSION)
        && capabilities
            .get("extensions")
            .and_then(|ext| ext.get(EVENTS_EXTENSION))
            .is_some()
}

/// One event type from `events/list`, with the raw schemas kept for display
/// and for create-time validation. Schemas are validated fail-closed before
/// use; an unsupported schema rejects the trigger instead of guessing.
#[derive(Clone, Debug, serde::Serialize)]
pub struct EventType {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub delivery: Vec<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(rename = "payloadSchema")]
    pub payload_schema: Value,
}

/// Parse `events/list`, skipping events whose schemas this build cannot
/// validate (fail closed per event). Returns the supported types plus the
/// names of skipped unsupported-schema events so creation can say why.
pub fn parse_event_types_detailed(value: &Value) -> Result<(Vec<EventType>, Vec<String>), String> {
    parse_event_types_inner(value)
}

pub fn parse_event_types(value: &Value) -> Result<Vec<EventType>, String> {
    Ok(parse_event_types_detailed(value)?.0)
}

fn parse_event_types_inner(value: &Value) -> Result<(Vec<EventType>, Vec<String>), String> {
    let events = value
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| "events/list result has no events array".to_string())?;
    let mut out = Vec::with_capacity(events.len());
    let mut unsupported: Vec<String> = Vec::new();
    for (index, entry) in events.iter().enumerate() {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| format!("events/list entry {index} has no name"))?
            .to_string();
        let delivery_raw = entry
            .get("delivery")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("event {name} has no delivery array"))?;
        let mut delivery = Vec::with_capacity(delivery_raw.len());
        for item in delivery_raw {
            let item = item
                .as_str()
                .ok_or_else(|| format!("event {name} delivery entries must be strings"))?;
            delivery.push(item.to_string());
        }
        let input_schema = entry
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!(true));
        let payload_schema = entry
            .get("payloadSchema")
            .cloned()
            .unwrap_or_else(|| json!(true));
        // Compile-check both schemas now: discovery must never hand out a
        // schema this build cannot validate against, fail-closed. One
        // unsupported event is skipped (recorded by name), never poisons
        // the whole list; creating a trigger on it fails explicitly.
        if check_schema_structure(&input_schema, 0).is_err()
            || check_schema_structure(&payload_schema, 0).is_err()
        {
            unsupported.push(name);
            continue;
        }
        out.push(EventType {
            name,
            description: entry
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_string),
            delivery,
            input_schema,
            payload_schema,
        });
    }
    Ok((out, unsupported))
}

pub use crate::mcp_schema::{check_schema_structure, validate_schema};

// ---------- events/stream client ----------

/// Connection facts cloned out of the shared MCP connection so a listener
/// thread owns its own HTTP stream and never holds the connection mutex.
#[derive(Clone, Debug)]
pub struct StreamEndpoint {
    pub url: String,
    pub session_id: Option<String>,
    pub protocol_version: String,
}

#[derive(Clone, Debug)]
pub enum StreamMessage {
    Active {
        cursor: Option<String>,
        truncated: bool,
        heartbeat_ms: u64,
    },
    Event {
        event_id: String,
        name: String,
        timestamp: String,
        data: Value,
        cursor: Option<String>,
    },
    Heartbeat {
        cursor: Option<String>,
    },
    Error {
        message: String,
    },
    Terminated {
        message: String,
    },
}

/// What the sink wants the stream loop to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamControl {
    Continue,
    /// Stop reading; the supervisor reconnects from the persisted cursor.
    Disconnect,
    /// Stop reading; the supervisor treats this as terminal for the thread.
    Stop,
}

#[derive(Clone, Debug)]
pub enum StreamEnd {
    Cancelled,
    Ended,
    Rejected(String),
    Io(String),
    MessageDisconnect,
    MessageStop,
}

fn cursor_string(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn subscription_matches(params: &Value) -> bool {
    match params
        .get("_meta")
        .and_then(|meta| meta.get("io.modelcontextprotocol/subscriptionId"))
    {
        None => true,
        Some(Value::Number(number)) => number.as_u64() == Some(STREAM_REQUEST_ID),
        Some(Value::String(text)) => text.as_str() == STREAM_REQUEST_ID.to_string().as_str(),
        Some(_) => false,
    }
}

fn error_message(error: &Value) -> String {
    error
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| error.to_string())
}

/// Extract one complete SSE frame's `data:` payload, if a blank-line
/// delimited frame is buffered.
fn take_frame(buffer: &mut Vec<u8>) -> Option<String> {
    let plain = buffer.windows(2).position(|window| window == b"\n\n");
    let crlf = buffer.windows(4).position(|window| window == b"\r\n\r\n");
    let (start, end) = match (plain, crlf) {
        (Some(a), Some(b)) if a <= b => (a, a + 2),
        (Some(a), None) => (a, a + 2),
        (None, Some(b)) => (b, b + 4),
        (Some(_), Some(b)) => (b, b + 4),
        (None, None) => return None,
    };
    let frame: Vec<u8> = buffer.drain(..end).collect();
    let text = String::from_utf8_lossy(&frame[..start]);
    let mut data = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    Some(data)
}

struct Watchdog {
    started: Instant,
    last_seen: Instant,
    active_seen: bool,
    heartbeat_ms: u64,
}

impl Watchdog {
    fn deadline(&self) -> Instant {
        if self.active_seen {
            self.last_seen + Duration::from_millis(self.heartbeat_ms.saturating_mul(3).max(1_500))
        } else {
            self.started + Duration::from_millis(DEFAULT_HEARTBEAT_MS)
        }
    }
}

/// Open one `events/stream` subscription and feed notifications to `on_message`
/// until the stream ends, the sink stops it, `cancel` is set, or the heartbeat
/// watchdog fires. Short (250 ms) read timeouts keep cancellation and the
/// watchdog responsive without a total request timeout.
#[allow(clippy::too_many_arguments)]
pub fn stream_events(
    endpoint: &StreamEndpoint,
    event: &str,
    arguments: &Value,
    cursor: Option<&str>,
    max_age_ms: Option<u64>,
    cancel: &Arc<AtomicBool>,
    on_message: &mut dyn FnMut(StreamMessage) -> StreamControl,
) -> StreamEnd {
    if cancel.load(Ordering::Relaxed) {
        return StreamEnd::Cancelled;
    }
    let mut params = json!({"name": event});
    if let Some(object) = params.as_object_mut() {
        if !arguments.is_null() {
            object.insert("arguments".to_string(), arguments.clone());
        }
        if let Some(cursor) = cursor {
            object.insert("cursor".to_string(), json!(cursor));
        }
        if let Some(max_age) = max_age_ms {
            object.insert("maxAgeMs".to_string(), json!(max_age));
        }
    }
    let payload = json!({
        "jsonrpc": "2.0",
        "id": STREAM_REQUEST_ID,
        "method": "events/stream",
        "params": params,
    });
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_millis(250))
        .timeout_write(Duration::from_secs(10))
        .build();
    let mut request = agent
        .post(&endpoint.url)
        .set("content-type", "application/json")
        .set("accept", "application/json, text/event-stream")
        .set("MCP-Protocol-Version", &endpoint.protocol_version)
        .set("Mcp-Method", "events/stream");
    if let Some(session) = &endpoint.session_id {
        request = request.set("Mcp-Session-Id", session);
    }
    let response = match request.send_string(&payload.to_string()) {
        Ok(response) => response,
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|value| value.get("error").cloned())
                .map(|error| error_message(&error))
                .unwrap_or_else(|| {
                    if text.is_empty() {
                        format!("events/stream rejected with HTTP {code}")
                    } else {
                        text.chars().take(200).collect()
                    }
                });
            // A JSON-RPC rejection is terminal for this subscription; a
            // bare HTTP 5xx is treated as a transient disconnect instead.
            return if code >= 500 {
                StreamEnd::Io(message)
            } else {
                StreamEnd::Rejected(message)
            };
        }
        Err(error) => return StreamEnd::Io(error.to_string()),
    };
    let _ = response.header("Mcp-Session-Id");
    let mut reader = response.into_reader();
    let mut watchdog = Watchdog {
        started: Instant::now(),
        last_seen: Instant::now(),
        active_seen: false,
        heartbeat_ms: DEFAULT_HEARTBEAT_MS,
    };
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return StreamEnd::Cancelled;
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                if let Some(data) = take_frame(&mut buffer).filter(|data| !data.trim().is_empty()) {
                    if let Ok(value) = serde_json::from_str::<Value>(&data) {
                        if let Some(end) = handle_value(&value, event, &mut watchdog, on_message) {
                            return end;
                        }
                    }
                } else if !buffer.is_empty() {
                    // Final frame without its trailing blank line: accept
                    // both raw JSON and `data:`-framed leftovers.
                    let text = String::from_utf8_lossy(&buffer).to_string();
                    let mut data = String::new();
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("data:") {
                            if !data.is_empty() {
                                data.push('\n');
                            }
                            data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
                        }
                    }
                    let candidate = if data.is_empty() {
                        text.trim().to_string()
                    } else {
                        data
                    };
                    if !candidate.is_empty() {
                        if let Ok(value) = serde_json::from_str::<Value>(&candidate) {
                            if let Some(end) =
                                handle_value(&value, event, &mut watchdog, on_message)
                            {
                                return end;
                            }
                        }
                    }
                }
                return StreamEnd::Ended;
            }
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() > MAX_FRAME_BYTES {
                    return StreamEnd::Io("oversized SSE frame".to_string());
                }
                while let Some(data) = take_frame(&mut buffer) {
                    if data.trim().is_empty() {
                        continue;
                    }
                    let Ok(value) = serde_json::from_str::<Value>(&data) else {
                        continue;
                    };
                    if let Some(end) = handle_value(&value, event, &mut watchdog, on_message) {
                        return end;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        return StreamEnd::Cancelled;
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() > watchdog.deadline() {
                    return StreamEnd::Io("heartbeat watchdog timeout".to_string());
                }
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return StreamEnd::Io(error.to_string()),
        }
    }
}

fn control_end(control: StreamControl) -> Option<StreamEnd> {
    match control {
        StreamControl::Continue => None,
        StreamControl::Disconnect => Some(StreamEnd::MessageDisconnect),
        StreamControl::Stop => Some(StreamEnd::MessageStop),
    }
}

fn handle_value(
    value: &Value,
    subscribed_event: &str,
    watchdog: &mut Watchdog,
    on_message: &mut dyn FnMut(StreamMessage) -> StreamControl,
) -> Option<StreamEnd> {
    let id_matches = value.get("id").and_then(Value::as_u64) == Some(STREAM_REQUEST_ID);
    if id_matches {
        if let Some(error) = value.get("error") {
            return Some(StreamEnd::Rejected(error_message(error)));
        }
        if value.get("method").is_none() && value.get("result").is_some() {
            return Some(StreamEnd::Ended);
        }
    }
    let method = value.get("method").and_then(Value::as_str)?;
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    if !subscription_matches(&params) {
        return None;
    }
    watchdog.last_seen = Instant::now();
    let message = match method {
        "notifications/events/active" => {
            let heartbeat_ms = params
                .get("heartbeatMs")
                .and_then(Value::as_u64)
                .filter(|value| *value > 0)
                .unwrap_or(DEFAULT_HEARTBEAT_MS)
                .min(3_600_000);
            watchdog.heartbeat_ms = heartbeat_ms;
            watchdog.active_seen = true;
            StreamMessage::Active {
                cursor: cursor_string(params.get("cursor")),
                truncated: params
                    .get("truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                heartbeat_ms,
            }
        }
        "notifications/events/event" => {
            let event_id = match params.get("eventId") {
                Some(Value::String(text)) => text.clone(),
                Some(Value::Number(number)) => number.to_string(),
                _ => return None,
            };
            StreamMessage::Event {
                event_id,
                name: params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(subscribed_event)
                    .to_string(),
                timestamp: params
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                data: params.get("data").cloned().unwrap_or(Value::Null),
                cursor: cursor_string(params.get("cursor")),
            }
        }
        "notifications/events/heartbeat" => StreamMessage::Heartbeat {
            cursor: cursor_string(params.get("cursor")),
        },
        "notifications/events/error" => StreamMessage::Error {
            message: params
                .get("error")
                .map(error_message)
                .unwrap_or_else(|| "stream error notification".to_string()),
        },
        "notifications/events/terminated" => StreamMessage::Terminated {
            message: params
                .get("error")
                .map(error_message)
                .unwrap_or_else(|| "subscription terminated by server".to_string()),
        },
        _ => return None,
    };
    control_end(on_message(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_is_a_date_compare() {
        assert!(version_at_least("2026-07-28", EVENTS_PROTOCOL_VERSION));
        assert!(version_at_least("2027-01-01", EVENTS_PROTOCOL_VERSION));
        assert!(!version_at_least("2026-07-27", EVENTS_PROTOCOL_VERSION));
        assert!(!version_at_least("2024-11-05", EVENTS_PROTOCOL_VERSION));
        assert!(!version_at_least("garbage", EVENTS_PROTOCOL_VERSION));
        assert!(!version_at_least("2026-13-01", EVENTS_PROTOCOL_VERSION));
    }

    #[test]
    fn capability_needs_http_modern_version_and_extension() {
        let caps = json!({"extensions": {EVENTS_EXTENSION: {"listChanged": true}}});
        assert!(is_events_capable(true, "2026-07-28", &caps));
        assert!(!is_events_capable(false, "2026-07-28", &caps));
        assert!(!is_events_capable(true, "2024-11-05", &caps));
        assert!(!is_events_capable(true, "2026-07-28", &json!({})));
    }

    #[test]
    fn schema_subset_validates_common_shapes() {
        let schema = json!({
            "type": "object",
            "properties": {
                "topic": {"type": "string", "minLength": 1},
                "n": {"type": "integer", "minimum": 0},
                "tag": {"type": ["string", "null"]}
            },
            "required": ["topic"],
            "additionalProperties": false
        });
        assert!(validate_schema(&json!({"topic": "x", "n": 2}), &schema).is_ok());
        assert!(validate_schema(&json!({"n": 2}), &schema).is_err());
        assert!(validate_schema(&json!({"topic": 3}), &schema).is_err());
        assert!(validate_schema(&json!({"topic": "x", "extra": 1}), &schema).is_err());
        assert!(validate_schema(&json!({"topic": "x", "n": -1}), &schema).is_err());
        assert!(validate_schema(&json!({"topic": ""}), &schema).is_err());
        assert!(validate_schema(&json!({"topic": "x", "tag": null}), &schema).is_ok());
        assert!(validate_schema(&json!({"topic": "x", "n": 1.5}), &schema).is_err());
    }

    #[test]
    fn unsupported_schema_keywords_fail_closed() {
        for schema in [
            json!({"type": "string", "pattern": "^a"}),
            json!({"$ref": "#/definitions/x"}),
            json!({"type": "string", "format": "email"}),
            json!({"type": "object", "propertyNames": {"type": "string"}}),
            json!({"type": "array", "items": [{"type": "string"}]}),
            json!({"type": "wat"}),
            json!({"type": "string", "minLength": "1"}),
        ] {
            assert!(
                validate_schema(&json!("x"), &schema).is_err(),
                "schema must fail closed: {schema}"
            );
        }
        // Combinators inside the subset still work.
        let schema = json!({"anyOf": [{"type": "string"}, {"type": "integer"}]});
        assert!(validate_schema(&json!("x"), &schema).is_ok());
        assert!(validate_schema(&json!(true), &schema).is_err());
        let schema = json!({"allOf": [{"type": "integer"}, {"minimum": 5}]});
        assert!(validate_schema(&json!(7), &schema).is_ok());
        assert!(validate_schema(&json!(3), &schema).is_err());
    }

    #[test]
    fn event_types_are_parsed_strictly() {
        let parsed = parse_event_types(&json!({"events": [{
            "name": "ping",
            "description": "Ping",
            "delivery": ["push"],
            "inputSchema": {"type": "object"},
            "payloadSchema": {"type": "object"}
        }]}))
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].delivery, vec!["push".to_string()]);
        assert!(parse_event_types(&json!({"events": [{"delivery": []}]})).is_err());
        assert!(parse_event_types(&json!({"nope": []})).is_err());
        // One unsupported-schema event is skipped, not a whole-list error.
        let (supported, unsupported) = parse_event_types_detailed(&json!({"events": [
            {
                "name": "bad", "delivery": ["push"],
                "inputSchema": {"type": "string", "pattern": "x"},
                "payloadSchema": true
            },
            {
                "name": "good", "delivery": ["push"],
                "inputSchema": {"type": "object"},
                "payloadSchema": {"type": "object"}
            }
        ]}))
        .unwrap();
        assert_eq!(supported.len(), 1);
        assert_eq!(supported[0].name, "good");
        assert_eq!(unsupported, vec!["bad".to_string()]);
        // Empty `type: []` is an unsupported schema, never a pass.
        assert!(validate_schema(&json!("x"), &json!({"type": []})).is_err());
        assert!(check_schema_structure(&json!({"type": []}), 0).is_err());
    }
}
