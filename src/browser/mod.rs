//! Headless browser surface (#91/#88).
//!
//! One shared `browser_*` tool surface with two backends: the built-in
//! sandboxed CDP engine (`engine: "cdp"`) and an operator-configured external
//! HTTP-MCP server (`engine: "mcp"`). Both backends share the same strict
//! argument validation, URL policy, output cap/scrubbing and untrusted-data
//! formatting. Tabs and contexts are always keyed by the authenticated
//! `(username, session_id)` pair; tool arguments never carry identity.

pub mod actions;
pub mod artifacts;
pub mod cdp;
pub mod config;
pub mod control;
pub mod engine;
pub mod frame_config;
pub mod frames;
pub mod jpeg;
pub mod manager;
mod redaction;
pub mod signin;
pub mod stream;
pub mod tools;

pub use config::{role_can_use_browser, validate_browser_config};
pub use manager::{
    BrowserHook, BrowserManager, RateLimitHook, BROWSER_BUSY_ERROR, BROWSER_GATE_ERROR,
    BROWSER_START_ERROR, BROWSER_TAB_ERROR,
};
pub use tools::{
    browser_tool_definitions, cap_text, is_browser_call_name, is_browser_mcp_call_name,
    is_browser_surface_name, is_browser_tool, validate_browser_url, BROWSER_MCP_PERMISSION,
    BROWSER_PERMISSION,
};

/// Wire protocol for external browser-surface clients (#154). An attach
/// response for `surface: "browser"` and the live WebSocket `ready` message
/// carry this number; incompatible changes bump it.
pub const CLIENT_PROTOCOL: u32 = 1;

/// Headless tool names, in stable publication order.
pub const TOOL_NAMES: &[&str] = &[
    "browser_tabs",
    "browser_open",
    "browser_navigate",
    "browser_focus",
    "browser_close",
    "browser_snapshot",
    "browser_find",
    "browser_evaluate",
    "browser_console",
    "browser_network_list",
];

pub fn is_headless_browser_tool(name: &str) -> bool {
    is_browser_tool(name)
}

/// Assemble the Code Mode browser hook here so `agent.rs` stays under the
/// repository size ceiling. No identity is taken from the model.
pub fn agent_code_hook(
    agent: &crate::agent::Agent,
    session: &crate::db::Session,
    username: &str,
    spec: &crate::agents::AgentSpec,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    rate_limit: RateLimitHook,
    session_servers: Option<&[String]>,
) -> Option<BrowserHook> {
    BrowserManager::code_hook(
        agent.browser.clone(),
        username.to_string(),
        session.id.clone(),
        spec.id,
        cancel.clone(),
        rate_limit,
        session_servers,
    )
}

/// Chat dispatch for one browser tool, kept out of `agent.rs` for the same
/// reason; all gates still run inside `BrowserManager::call`.
#[allow(clippy::too_many_arguments)]
pub fn agent_call(
    agent: &crate::agent::Agent,
    tool: &str,
    args: &serde_json::Value,
    username: &str,
    session_id: &str,
    agent_id: &str,
    permissions: &[String],
    session_servers: Option<&[String]>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    dispatch_call(
        agent.browser.as_deref(),
        tool,
        args,
        username,
        session_id,
        agent_id,
        permissions,
        session_servers,
        cancel,
    )
}

/// Production construction helper; keeps App wiring to one line while the
/// fail-closed profile registry stays the only source of local browser state.
/// The store supplies the authoritative session-existence check used when a
/// started context is about to be installed.
pub fn build_manager(
    config: std::sync::Arc<crate::config::Config>,
    mcp: std::sync::Arc<crate::mcp::McpManager>,
    profiles: std::sync::Arc<crate::browser_sandbox::BrowserProfiles>,
    control: std::sync::Arc<crate::browser::control::BrowserControl>,
    store: std::sync::Arc<crate::db::Store>,
) -> std::sync::Arc<BrowserManager> {
    let mut manager = BrowserManager::new(config, mcp, profiles);
    manager.set_control_guard(control);
    manager.set_session_check(std::sync::Arc::new(move |owner, session| {
        store.get_session(session, owner).ok().flatten().is_some()
    }));
    std::sync::Arc::new(manager)
}

/// Merge the shared browser definitions with the MCP catalogue in one place,
/// so the agent turn stays small and the two backends cannot drift. The
/// browser surface is only offered when the session subset still selects its
/// backend: in MCP mode the external browser server is an MCP server like any
/// other, while CDP calls are native and ignore the subset.
pub fn merge_tool_definitions(
    manager: Option<&BrowserManager>,
    mcp_definitions: Vec<serde_json::Value>,
    username: &str,
    agent: &str,
    session_servers: Option<&[String]>,
) -> Vec<serde_json::Value> {
    match manager {
        Some(manager) => {
            let mut definitions = manager.filter_mcp_definitions(mcp_definitions);
            if manager.subset_allows_backend(session_servers) {
                definitions.extend(manager.tool_definitions(username, agent));
            }
            definitions
        }
        None => mcp_definitions,
    }
}

/// Build the full turn tool catalogue: MCP definitions (filtered so no server
/// can publish a second browser schema) plus the shared browser definitions.
/// Kept here so `agent.rs` stays under the repository size ceiling.
pub fn turn_tool_definitions(
    agent: &crate::agent::Agent,
    spec: &crate::agents::AgentSpec,
    username: &str,
    session_id: &str,
    permissions: &[String],
    session_servers: Option<&[String]>,
) -> Vec<serde_json::Value> {
    let mcp_tools = agent.mcp.tool_definitions_with_principal(
        spec.id,
        permissions,
        session_servers,
        Some(&crate::mcp::McpPrincipal {
            username: username.to_string(),
            session_id: Some(session_id.to_string()),
        }),
    );
    merge_tool_definitions(
        agent.browser.as_deref(),
        mcp_tools,
        username,
        spec.id,
        session_servers,
    )
}

/// Chat, Code Mode and hallucinated `browser_*` names all land here. Without
/// a manager every browser call is a fixed hard rejection.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_call(
    manager: Option<&BrowserManager>,
    tool: &str,
    args: &serde_json::Value,
    username: &str,
    session_id: &str,
    agent: &str,
    permissions: &[String],
    session_servers: Option<&[String]>,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    match manager {
        Some(manager) => manager.call(
            tool,
            args,
            username,
            session_id,
            agent,
            permissions,
            session_servers,
            cancel,
        ),
        None => Err(BROWSER_GATE_ERROR.to_string()),
    }
}
