//! Engine lifecycle and per-session context state (#91).
//!
//! The state machine is `starting → ready → failed | unsupported` (no
//! download/verification phase: no browser binary is shipped or discovered).
//! A context is always keyed by the authenticated `(username, session_id)`;
//! its CDP socket path comes exclusively from the #90 profile registry.

use super::cdp::{CdpClient, EventCallback};
use crate::browser_sandbox::{BrowserProfiles, CdpPipe};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use crate::browser_sandbox::BrowserProfileState as EngineState;

/// Bounded wait for a `starting` profile to become `ready`.
pub const DEFAULT_ENGINE_WAIT: Duration = Duration::from_secs(5);
const MAX_EVENT_LINES: usize = 256;
const MAX_EVENT_LINE_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedProfile {
    /// `AF_UNIX` socket supplied by the profile registry; never caller input.
    pub socket_path: PathBuf,
    /// Owner the CDP peer must present via `SO_PEERCRED` before the
    /// WebSocket handshake is written, and the owner the pre-connect
    /// `lstat` check expects. Mandatory: [`SandboxProfileSource`] always
    /// maps the profile's sandbox UID, so no production path can skip it.
    /// An in-process test fixture may report a simulated UID: that value is
    /// documentation, not a real credential boundary (only the root-gated
    /// CDP tests cross a real UID boundary).
    pub expected_peer_uid: u32,
    pub state: EngineState,
}

/// Test seam for the profile registry. Production always uses
/// [`SandboxProfileSource`], which delegates to `BrowserProfiles::start_with_args`
/// and therefore inherits every #90 fail-closed gate. Tests inject a source
/// that points at a fake `AF_UNIX` CDP server; no production code path can
/// select the test source.
pub trait ProfileSource: Send + Sync {
    fn ensure_ready(
        &self,
        username: &str,
        session_id: &str,
        args: &[String],
    ) -> Result<ResolvedProfile, String>;
    fn touch(&self, username: &str, session_id: &str);
    /// Move the browser's CDP pipe ends out exactly once (pipe transport).
    /// The default `None` keeps test sources and the socket transport on the
    /// existing `AF_UNIX`/WebSocket path.
    fn take_pipe(&self, _username: &str) -> Option<CdpPipe> {
        None
    }
    /// Terminate the owner's shared browser process. Stored profile data is
    /// kept on disk.
    fn stop(&self, username: &str) -> Result<bool, String>;
    fn remove_user(&self, username: &str) -> Result<(), String>;
    fn stop_all(&self) -> usize;
}

pub struct SandboxProfileSource {
    pub profiles: Arc<BrowserProfiles>,
}

impl ProfileSource for SandboxProfileSource {
    fn ensure_ready(
        &self,
        username: &str,
        session_id: &str,
        args: &[String],
    ) -> Result<ResolvedProfile, String> {
        // A concurrent first call may already own the per-key start lock.
        // Reading the registry snapshot (no key lock) lets the readiness
        // barrier wait for that start instead of turning "already starting"
        // into a failed context. Ready/Starting entries were already gated
        // by #90 when created; Failed/Unsupported go through start_with_args
        // so its fail-closed checks and cleanup still run.
        if let Some(existing) = self.profiles.profile(username) {
            if matches!(existing.state, EngineState::Ready | EngineState::Starting) {
                return Ok(ResolvedProfile {
                    socket_path: existing.socket_path,
                    // The owner of the profile directory and of the CDP
                    // process: the root server must never talk to a peer
                    // outside this UID.
                    expected_peer_uid: existing.uid,
                    state: existing.state,
                });
            }
        }
        let profile = self.profiles.start_with_args(username, session_id, args)?;
        Ok(ResolvedProfile {
            socket_path: profile.socket_path,
            expected_peer_uid: profile.uid,
            state: profile.state,
        })
    }
    fn touch(&self, username: &str, session_id: &str) {
        self.profiles.touch(username, session_id);
    }
    fn take_pipe(&self, username: &str) -> Option<CdpPipe> {
        self.profiles.take_cdp_pipe(username)
    }
    fn stop(&self, username: &str) -> Result<bool, String> {
        self.profiles.stop(username)
    }
    fn remove_user(&self, username: &str) -> Result<(), String> {
        self.profiles.remove_user(username)
    }
    fn stop_all(&self) -> usize {
        self.profiles.stop_all()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tab {
    pub target_id: String,
    /// CDP flat-session id, distinct from the Hans session id.
    pub session_id: String,
    pub url: String,
    pub title: String,
    pub focused: bool,
}

/// Console/network entries are kept in memory per tab context only. They are
/// never written to the database, events or audit log.
#[derive(Clone, Default)]
pub struct EventBuffers {
    pub console: Arc<Mutex<VecDeque<String>>>,
    pub network: Arc<Mutex<VecDeque<String>>>,
}

fn push_line(buffer: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut line = line;
    if line.len() > MAX_EVENT_LINE_BYTES {
        // Page/console data is untrusted: a multibyte character can straddle
        // the byte limit. `String::truncate` panics off a char boundary, which
        // would kill the CDP reader thread and leave pending calls hanging.
        let mut end = MAX_EVENT_LINE_BYTES;
        while end > 0 && !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    let mut guard = buffer.lock().unwrap_or_else(|error| error.into_inner());
    guard.push_back(line);
    while guard.len() > MAX_EVENT_LINES {
        guard.pop_front();
    }
}

fn arg_text(value: &Value) -> String {
    value
        .get("value")
        .and_then(Value::as_str)
        .or_else(|| value.get("description").and_then(Value::as_str))
        .or_else(|| value.as_str())
        .unwrap_or_default()
        .to_string()
}

impl EventBuffers {
    /// Callback installed on the CDP reader thread. Unknown events are ignored.
    pub fn callback(&self) -> EventCallback {
        let console = self.console.clone();
        let network = self.network.clone();
        Arc::new(move |event: &Value| {
            let Some(method) = event.get("method").and_then(Value::as_str) else {
                return;
            };
            let params = event.get("params").unwrap_or(&Value::Null);
            match method {
                "Runtime.consoleAPICalled" | "Log.entryAdded" => {
                    let text = if method == "Runtime.consoleAPICalled" {
                        params
                            .get("args")
                            .and_then(Value::as_array)
                            .map(|args| args.iter().map(arg_text).collect::<Vec<_>>().join(" "))
                            .unwrap_or_default()
                    } else {
                        params
                            .get("entry")
                            .and_then(|entry| entry.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string()
                    };
                    if !text.is_empty() {
                        push_line(&console, text);
                    }
                }
                "Network.requestWillBeSent" => {
                    let request = params.get("request").unwrap_or(&Value::Null);
                    let method = request
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("GET");
                    let url = request.get("url").and_then(Value::as_str).unwrap_or("");
                    push_line(&network, format!("{method} {url}"));
                }
                "Network.responseReceived" => {
                    let response = params.get("response").unwrap_or(&Value::Null);
                    let status = response.get("status").and_then(Value::as_u64).unwrap_or(0);
                    let url = response.get("url").and_then(Value::as_str).unwrap_or("");
                    push_line(&network, format!("{status} {url}"));
                }
                _ => {}
            }
        })
    }

    pub fn console_lines(&self, limit: usize) -> Vec<String> {
        let guard = self
            .console
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        guard.iter().rev().take(limit).cloned().collect()
    }

    pub fn network_lines(&self, limit: usize) -> Vec<String> {
        let guard = self
            .network
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        guard.iter().rev().take(limit).cloned().collect()
    }
}

pub struct Context {
    pub state: EngineState,
    pub error: Option<String>,
    pub client: Option<Arc<CdpClient>>,
    pub buffers: EventBuffers,
    pub tabs: BTreeMap<String, Tab>,
    pub next_tab: u64,
    pub last_used_ms: u64,
}

impl Default for Context {
    fn default() -> Self {
        Self {
            state: EngineState::Starting,
            error: None,
            client: None,
            buffers: EventBuffers::default(),
            tabs: BTreeMap::new(),
            next_tab: 0,
            last_used_ms: 0,
        }
    }
}

impl Context {
    pub fn tab(&self, tab_id: &str) -> Option<&Tab> {
        self.tabs.get(tab_id)
    }

    pub fn set_state(&mut self, state: EngineState) {
        self.state = state;
    }

    pub fn snapshot_json(&self) -> String {
        let focused = self
            .tabs
            .iter()
            .find(|(_, tab)| tab.focused)
            .map(|(id, _)| id.as_str());
        let tabs: Vec<Value> = self
            .tabs
            .iter()
            .map(|(id, tab)| {
                json!({
                    "tabID": id,
                    "url": tab.url,
                    "title": tab.title,
                    "active": tab.focused,
                })
            })
            .collect();
        json!({"tabs": tabs, "focusedTabID": focused}).to_string()
    }
}

/// Format an accessibility tree into `@eN`-referenced text. Depth limits how
/// many tree levels are walked; the ref numbering is stable within one result.
pub fn format_ax_tree(nodes: &[Value], depth: Option<u32>) -> String {
    if nodes.is_empty() {
        return "(empty accessibility tree)".to_string();
    }
    let ids: Vec<&str> = nodes
        .iter()
        .filter_map(|node| node.get("nodeId").and_then(Value::as_str))
        .collect();
    let children: std::collections::BTreeSet<&str> = nodes
        .iter()
        .flat_map(|node| {
            node.get("childIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
        })
        .collect();
    let roots: Vec<&Value> = nodes
        .iter()
        .filter(|node| {
            node.get("nodeId")
                .and_then(Value::as_str)
                .is_none_or(|id| !children.contains(id))
        })
        .collect();
    let mut out = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut queue: Vec<(&Value, u32)> = roots
        .into_iter()
        .map(|node| (node, 1u32))
        .chain(nodes.iter().map(|node| (node, 1u32)))
        .collect();
    let limit = depth.unwrap_or(32).clamp(1, 32);
    let mut emitted = 0usize;
    // Roots were appended first; reverse so LIFO traversal emits them first.
    queue.reverse();
    while let Some((node, level)) = queue.pop() {
        if emitted >= 512 {
            break;
        }
        let Some(id) = node.get("nodeId").and_then(Value::as_str) else {
            continue;
        };
        if !visited.insert(id.to_string()) {
            continue;
        }
        let role = node
            .get("role")
            .and_then(|role| role.get("value"))
            .and_then(Value::as_str)
            .unwrap_or("node");
        let name = node
            .get("name")
            .and_then(|name| name.get("value"))
            .and_then(Value::as_str)
            .unwrap_or("");
        emitted += 1;
        out.push(format!("@e{emitted} {role}: {name}"));
        if level < limit {
            if let Some(children) = node.get("childIds").and_then(Value::as_array) {
                for child in children.iter().filter_map(Value::as_str) {
                    if let Some(found) = nodes.iter().find(|candidate| {
                        candidate.get("nodeId").and_then(Value::as_str) == Some(child)
                    }) {
                        queue.push((found, level + 1));
                    }
                }
            }
        }
    }
    if emitted == 0 {
        for id in ids {
            emitted += 1;
            out.push(format!("@e{emitted} node: {id}"));
            if emitted >= 512 {
                break;
            }
        }
    }
    if out.is_empty() {
        "(empty accessibility tree)".to_string()
    } else {
        out.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_line_truncates_multibyte_text_on_a_char_boundary() {
        let buffers = EventBuffers::default();
        let callback = buffers.callback();
        let event = json!({
            "method": "Runtime.consoleAPICalled",
            "params": {"args": [{"value": "€".repeat(2000)}]}
        });
        // Before the char-boundary fix this panicked in the CDP reader thread.
        callback(&event);
        let lines = buffers.console_lines(1);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() <= MAX_EVENT_LINE_BYTES);
        assert!(lines[0].chars().all(|ch| ch == '€'));
        assert_eq!(
            lines[0].chars().count(),
            MAX_EVENT_LINE_BYTES / '€'.len_utf8()
        );
    }
}
