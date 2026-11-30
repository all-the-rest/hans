//! Session/profile model and the transport seam shared by both Rune clients.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::VecDeque;
use ui_blocks::Block;

/// One row of `GET /api/sessions`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub agent: String,
    #[serde(rename = "parentId", default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub updated_at: i64,
}

/// The response of `GET /api/sessions/:id`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionDetail {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub messages: Vec<Message>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Message {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// Typed widgets supplied by the server. When absent, blocks are derived
    /// from the classic fields so older sessions still render nicely.
    #[serde(default)]
    pub blocks: Option<Vec<Block>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ToolCall {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

/// One saved server connection. Passwords are deliberately absent: the
/// password belongs to the platform's secret store (env/keychain/keystore)
/// and is handed to the transport at startup, never to this model or its
/// JSON/localStorage representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    /// Unix time in milliseconds of the last activation; `0` means never.
    #[serde(default)]
    pub last_used: u64,
}

impl ServerProfile {
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        username: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            username: username.into(),
            last_used: 0,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("profile name is empty".to_string());
        }
        if self.username.trim().is_empty() {
            return Err("profile username is empty".to_string());
        }
        if !valid_server_url(&self.url) {
            return Err("server URL must be http(s)://host[:port] without credentials".to_string());
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

/// Accept only plain http(s) origins: no other scheme, no userinfo (`@`),
/// no whitespace/control characters, and a host that is not empty.
pub fn valid_server_url(value: &str) -> bool {
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

pub(crate) fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Desktop persistence. The binary owns the path; this crate only reads and
/// writes the JSON, dropping malformed entries instead of failing to start.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_profiles(path: impl AsRef<std::path::Path>) -> Vec<ServerProfile> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(profiles) = serde_json::from_str::<Vec<ServerProfile>>(&text) else {
        return Vec::new();
    };
    profiles
        .into_iter()
        .filter(ServerProfile::is_valid)
        .collect()
}

#[cfg(not(target_arch = "wasm32"))]
pub fn save_profiles(
    path: impl AsRef<std::path::Path>,
    profiles: &[ServerProfile],
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(profiles).map_err(|error| error.to_string())?;
    std::fs::write(path, json).map_err(|error| error.to_string())
}

/// A result delivered by a platform's API implementation. Native APIs answer
/// synchronously; the web API pushes the same updates when its fetches settle.
#[derive(Clone, Debug)]
pub enum ApiUpdate {
    Sessions(Result<Vec<SessionSummary>, String>),
    Session(String, Result<SessionDetail, String>),
}

/// The only platform seam: ask for data and hand completed results to the UI.
/// Implementations own their update queue so `State` stays transport-agnostic.
pub trait HansApi {
    /// Request the session list (`None`) or one transcript (`Some(id)`).
    fn refresh(&self, selected: Option<&str>);
    /// Pop the next completed request, if any.
    fn take(&self) -> Option<ApiUpdate>;
    /// Send the value of an `actions` block as an ordinary user message.
    /// Authentication, ownership and rate limits stay on the server side.
    fn send(&self, session_id: &str, content: &str);
    /// React to a profile switch in the transport (new base URL / auth).
    /// Default keeps existing single-server implementations working.
    fn switch_profile(&self, _profile: &ServerProfile) {}
}

/// A small queue helper for implementations on both platforms.
#[derive(Default)]
pub struct UpdateQueue(RefCell<VecDeque<ApiUpdate>>);

impl UpdateQueue {
    pub fn push(&self, update: ApiUpdate) {
        self.0.borrow_mut().push_back(update);
    }

    pub fn take_one(&self) -> Option<ApiUpdate> {
        self.0.borrow_mut().pop_front()
    }
}

pub(crate) fn truncate(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_string();
    }
    let mut out: String = value.chars().take(limit).collect();
    out.push('…');
    out
}
