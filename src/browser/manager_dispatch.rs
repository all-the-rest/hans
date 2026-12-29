//! Backend dispatch for the browser manager (#88/#91), kept out of
//! `manager.rs` (ratchet). A child module of `browser::manager`, so it reaches
//! the manager's private fields exactly like the code it replaced: validating
//! identity, gates and caps stays in `manager.rs`; this file only turns one
//! already-validated call into CDP traffic or an MCP request.

use super::{
    BrowserManager, BROWSER_GATE_ERROR, BROWSER_START_ERROR, BROWSER_TAB_ERROR, CDP_TIMEOUT,
};
use crate::browser::cdp::EventWait;
use crate::browser::engine::{format_ax_tree, Context, Tab};
use crate::browser::tools::{validate_result_url, BrowserCall};
use crate::mcp::McpPrincipal;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

impl BrowserManager {
    /// Dispatch one already-validated call to the CDP backend. The caller
    /// holds only this context's lock, never the shared context map, so slow
    /// CDP roundtrips cannot block other users or the idle reaper.
    pub(super) fn execute_cdp(
        &self,
        context: &mut Context,
        call: &BrowserCall,
        cancel: &Arc<AtomicBool>,
    ) -> Result<String, String> {
        let client = context
            .client
            .clone()
            .ok_or_else(|| BROWSER_START_ERROR.to_string())?;
        let request = |method: &str, params: Value, tab: Option<&Tab>| {
            client.request(
                method,
                params,
                tab.map(|tab| tab.session_id.as_str()),
                CDP_TIMEOUT,
                cancel,
            )
        };
        match call {
            BrowserCall::Tabs => Ok(context.snapshot_json()),
            BrowserCall::Open { url } => {
                let created = request("Target.createTarget", json!({"url": url}), None)?;
                let target_id = created
                    .get("targetId")
                    .and_then(Value::as_str)
                    .ok_or("CDP createTarget returned no targetId")?;
                let target = target_id.to_string();
                let attached = client.request_with_event(
                    "Target.attachToTarget",
                    json!({"targetId": target_id, "flatten": true}),
                    None,
                    EventWait::new("Target.attachedToTarget", move |event| {
                        event
                            .pointer("/params/targetInfo/targetId")
                            .and_then(Value::as_str)
                            == Some(target.as_str())
                    }),
                    CDP_TIMEOUT,
                    cancel,
                )?;
                let session = attached
                    .pointer("/params/sessionId")
                    .or_else(|| attached.get("sessionId"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                context.next_tab += 1;
                let tab_id = format!("tab-{}", context.next_tab);
                context.tabs.insert(
                    tab_id.clone(),
                    Tab {
                        target_id: target_id.to_string(),
                        session_id: session,
                        url: url.clone(),
                        title: String::new(),
                        focused: context.tabs.is_empty(),
                    },
                );
                Ok(json!({"tabID": tab_id, "url": url}).to_string())
            }
            BrowserCall::Navigate { tab_id, url } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let result = request("Page.navigate", json!({"url": url}), Some(tab))?;
                if let Some(final_url) = result.get("url").and_then(Value::as_str) {
                    validate_result_url(final_url)?;
                }
                let tab = context.tabs.get_mut(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                tab.url = url.clone();
                Ok(json!({"url": url}).to_string())
            }
            BrowserCall::Focus { tab_id } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                request(
                    "Target.activateTarget",
                    json!({"targetId": tab.target_id}),
                    None,
                )?;
                for (id, entry) in context.tabs.iter_mut() {
                    entry.focused = id == tab_id;
                }
                Ok(json!({"tabID": tab_id, "focused": true}).to_string())
            }
            BrowserCall::Close { tab_id } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                request(
                    "Target.closeTarget",
                    json!({"targetId": tab.target_id}),
                    None,
                )?;
                context.tabs.remove(tab_id);
                Ok(json!({"closed": true}).to_string())
            }
            BrowserCall::Snapshot { tab_id, depth } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let tree = request("Accessibility.getFullAXTree", json!({}), Some(tab))?;
                let nodes = tree
                    .get("nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                Ok(format_ax_tree(&nodes, *depth))
            }
            BrowserCall::Find { tab_id, query } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let tree = request("Accessibility.getFullAXTree", json!({}), Some(tab))?;
                let nodes = tree
                    .get("nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let needle = query.to_ascii_lowercase();
                let lines: Vec<String> = format_ax_tree(&nodes, None)
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().contains(&needle))
                    .take(256)
                    .map(str::to_string)
                    .collect();
                if lines.is_empty() {
                    Ok("no matches".to_string())
                } else {
                    Ok(lines.join("\n"))
                }
            }
            BrowserCall::Evaluate { tab_id, expression } => {
                let tab = context.tab(tab_id).ok_or(BROWSER_TAB_ERROR)?;
                let result = request(
                    "Runtime.evaluate",
                    json!({"expression": expression, "returnByValue": true}),
                    Some(tab),
                )?;
                let value = result.get("result").unwrap_or(&Value::Null);
                let rendered = value
                    .get("value")
                    .map(|value| match value {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    })
                    .or_else(|| {
                        value
                            .get("description")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .or_else(|| {
                        value
                            .get("exceptionDetails")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                Ok(rendered)
            }
            BrowserCall::Console { tab_id, limit } => {
                if context.tab(tab_id).is_none() {
                    return Err(BROWSER_TAB_ERROR.to_string());
                }
                Ok(context.buffers.console_lines(*limit).join("\n"))
            }
            BrowserCall::NetworkList { tab_id, limit } => {
                if context.tab(tab_id).is_none() {
                    return Err(BROWSER_TAB_ERROR.to_string());
                }
                Ok(context.buffers.network_lines(*limit).join("\n"))
            }
        }
    }

    /// Dispatch the same validated call to the configured external MCP server.
    /// `McpManager` supplies the signed principal/session headers and applies
    /// its own tool policy before the request leaves Hans. The session subset
    /// stays a hard cap here too: with no stored subset (`None`) the backend is
    /// reachable, an empty or excluding subset denies it like any MCP server.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_mcp(
        &self,
        tool: &str,
        call: &BrowserCall,
        username: &str,
        session_id: &str,
        agent: &str,
        permissions: &[String],
        session_servers: Option<&[String]>,
        cancel: &Arc<AtomicBool>,
        runtime: Option<crate::mcp::RuntimeMcpGuard<'_>>,
    ) -> Result<String, String> {
        let server = self
            .config
            .browser
            .server
            .as_deref()
            .ok_or(BROWSER_GATE_ERROR)?;
        let full_name = format!("mcp__{server}__{tool}");
        let principal = McpPrincipal {
            username: username.to_string(),
            session_id: Some(session_id.to_string()),
        };
        if let Some((lease, check)) = runtime {
            let names = session_servers.ok_or(BROWSER_GATE_ERROR)?;
            self.mcp.call_runtime(
                agent,
                &full_name,
                &call.arguments(),
                cancel,
                permissions,
                &principal,
                names,
                lease,
                true,
                check,
            )
        } else {
            self.mcp.call_internal(
                agent,
                &full_name,
                &call.arguments(),
                cancel,
                permissions,
                Some(&principal),
                session_servers,
            )
        }
    }
}
