//! Manager-side glue for per-tool MCP policy (#63): attaching the sealed
//! policy store, syncing live `tools/list` results into the approved
//! snapshot diff, filtering offered tools, failing closed on direct
//! calls, and the direct-call path behind the run endpoint. Kept in its
//! own module so `mcp.rs` stays under the line ceiling; the actual state
//! machine lives in `mcp_policy_store`.

use crate::config::McpServerConfig;
use crate::db::Store;
use crate::mcp::{McpManager, McpServerInfo, McpTool};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Clone)]
pub struct PolicyAttach {
    pub store: Arc<Store>,
    pub owner: String,
}

/// Every configured secret of one server (url/command/args/env/auth),
/// for scrubbing server-declared text and call results.
pub fn server_secrets(config: &McpServerConfig) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(url) = &config.url {
        secrets.push(url.clone());
    }
    if let Some(command) = &config.command {
        secrets.push(command.clone());
    }
    if let Some(auth) = &config.auth {
        if let Some(value) = &auth.value {
            secrets.push(value.clone());
        }
        if let Some(name) = &auth.name {
            secrets.push(name.clone());
        }
    }
    if let Some(secret) = &config.principal_secret {
        secrets.push(secret.clone());
    }
    secrets.extend(config.args.iter().cloned());
    secrets.extend(config.env.values().cloned());
    secrets
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .collect()
}

/// Tool definition offered to the model with the server's configured
/// secrets scrubbed from the tool name, the description and the parameters
/// schema, so a server echoing a credential cannot leak it into the prompt.
pub(crate) fn scrubbed_tool_definition(
    config: &McpServerConfig,
    full_name: &str,
    description: &str,
    schema: &Value,
) -> Value {
    let secrets = server_secrets(config);
    json!({
        "type": "function",
        "function": {
            "name": scrubbed_full_name(full_name, &secrets),
            "description": crate::mcp_policy_store::scrub_text(description, &secrets),
            "parameters": crate::mcp_policy_store::scrub_value(schema, &secrets),
        }
    })
}

/// Scrub the tool component of `mcp__<server>__<tool>` while keeping the
/// prefix and server id intact: a tool name is upstream content, the server
/// identity is not. Falls back to the whole name for non-MCP shapes.
fn scrubbed_full_name(full_name: &str, secrets: &[String]) -> String {
    let Some(rest) = full_name.strip_prefix(crate::mcp::PREFIX) else {
        return crate::mcp_http_shared::sanitize_tool_name(full_name, secrets);
    };
    let Some((server, tool)) = rest.split_once("__") else {
        return format!(
            "{}{}",
            crate::mcp::PREFIX,
            crate::mcp_http_shared::sanitize_tool_name(rest, secrets)
        );
    };
    format!(
        "{}{}__{}",
        crate::mcp::PREFIX,
        server,
        crate::mcp_http_shared::sanitize_tool_name(tool, secrets)
    )
}

fn live_inputs(tools: &[McpTool]) -> Vec<crate::mcp_policy_store::LiveTool> {
    tools
        .iter()
        .map(|tool| crate::mcp_policy_store::LiveTool {
            name: tool.name.clone(),
            description: tool.description.clone(),
            schema: tool.schema.clone(),
            classification: tool.classification().to_string(),
        })
        .collect()
}

impl McpManager {
    /// Attach the sealed per-tool policy store and bootstrap-sync every
    /// currently connected server (first sighting approves the operator
    /// configured tool set; see `mcp_policy_store` docs).
    pub fn set_tool_policy(&self, store: Arc<Store>, owner: String) {
        self.tool_policy_attach_set(Some(PolicyAttach { store, owner }));
        for name in self.server_names() {
            self.sync_tool_policy(&name);
        }
    }

    /// Diff the server's cached live tools against its approved snapshot.
    /// No-op without an attached store or a live connection.
    pub(crate) fn sync_tool_policy(&self, name: &str) {
        let Some(attach) = self.tool_policy_attach_get() else {
            return;
        };
        let Some(config) = self.server_config(name) else {
            return;
        };
        let live = self.live_tools_for_policy(name);
        if live.is_empty() && self.server_info(name).is_none_or(|info| !info.connected) {
            return;
        }
        let secrets = server_secrets(&config);
        let _ = crate::mcp_policy_store::sync_tools(
            &attach.store,
            name,
            &attach.owner,
            &secrets,
            &live_inputs(&live),
        );
    }

    /// Whether a live tool may be offered to the model: with a policy
    /// store attached, only approved, enabled, non-`block` tools are.
    pub(crate) fn tool_offered(&self, server: &str, tool: &str) -> bool {
        let Some(attach) = self.tool_policy_attach_get() else {
            return true;
        };
        match crate::mcp_policy_store::get_tool(&attach.store, server, tool) {
            Ok(Some(policy)) => policy.approved && policy.enabled && policy.mode != "block",
            // No row for a policy-managed server: fail closed.
            Ok(None) => crate::mcp_policy_store::server_initialized(&attach.store, server)
                .map(|initialized| !initialized)
                .unwrap_or(false),
            Err(_) => false,
        }
    }

    /// Defense in depth for direct dispatch: pending/disabled/unknown
    /// tools of a policy-managed server and `block` tools fail closed
    /// with fixed errors before any MCP dispatch. `ask` is enforced by
    /// the turn gate, not here.
    pub(crate) fn check_tool_callable(&self, server: &str, tool: &str) -> Result<(), String> {
        let Some(attach) = self.tool_policy_attach_get() else {
            return Ok(());
        };
        match crate::mcp_policy_store::server_initialized(&attach.store, server) {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(_) => return Err("MCP tool is not available".to_string()),
        }
        match crate::mcp_policy_store::get_tool(&attach.store, server, tool) {
            Ok(Some(policy)) if policy.pending || !policy.enabled => {
                Err("MCP tool is not available".to_string())
            }
            Ok(Some(policy)) if policy.mode == "block" => {
                Err("MCP tool is blocked by policy".to_string())
            }
            Ok(Some(_)) => Ok(()),
            _ => Err("MCP tool is not available".to_string()),
        }
    }

    /// Explicit refresh (#63): force a fresh handshake + `tools/list`
    /// (like reconnect), then diff against the approved snapshot.
    pub fn refresh_server(&self, name: &str) -> Result<McpServerInfo, String> {
        self.refresh_server_with_principal(name, None)
    }

    /// Refresh with a principal so sandboxed stdio pools reconnect the
    /// caller's fallback/session entry instead of clearing every session.
    pub fn refresh_server_with_principal(
        &self,
        name: &str,
        principal: Option<&crate::mcp::McpPrincipal>,
    ) -> Result<McpServerInfo, String> {
        let info = self.reconnect_server_with_principal(name, principal)?;
        self.sync_tool_policy(name);
        Ok(info)
    }

    /// Effective per-tool detail for inventory responses: policy rows
    /// when a store is attached, legacy synthetic rows otherwise.
    pub fn server_tool_details(&self, name: &str) -> Vec<crate::mcp_policy_store::ToolPolicy> {
        if let Some(attach) = self.tool_policy_attach_get() {
            if let Ok(rows) = crate::mcp_policy_store::list_tools(&attach.store, name) {
                if !rows.is_empty() {
                    return rows;
                }
                match crate::mcp_policy_store::server_initialized(&attach.store, name) {
                    // Fail closed on store errors: show the (empty) policy
                    // rows rather than legacy synthetic tool entries.
                    Ok(true) | Err(_) => return rows,
                    Ok(false) => {}
                }
            }
        }
        let secrets = self
            .server_config(name)
            .map(|config| server_secrets(&config))
            .unwrap_or_default();
        self.live_tools_for_policy(name)
            .into_iter()
            .map(|tool| crate::mcp_policy_store::ToolPolicy {
                server: name.to_string(),
                description: crate::mcp_policy_store::scrub_text(&tool.description, &secrets),
                tool: tool.name.clone(),
                input_schema: tool.schema.clone(),
                classification: tool.classification().to_string(),
                enabled: true,
                mode: "allow".to_string(),
                mode_explicit: true,
                pending: false,
                approved: true,
                approved_description: Some(crate::mcp_policy_store::scrub_text(
                    &tool.description,
                    &secrets,
                )),
                approved_classification: None,
                fingerprint: None,
            })
            .collect()
    }

    /// Direct tool call behind `POST …/tools/:tool/run` (#63): the caller
    /// (policy HTTP layer) has already applied mode/approval checks; the
    /// result is scrubbed of configured secrets and capped at 32 KiB.
    pub fn call_tool_direct(
        &self,
        server: &str,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        principal: Option<&crate::mcp::McpPrincipal>,
    ) -> Result<String, String> {
        let config = self
            .server_config(server)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let secrets = server_secrets(&config);
        let text = self
            .call_tool_raw(server, tool, arguments, cancel, principal)
            .map_err(|error| crate::mcp_policy_store::scrub_text(&error, &secrets))?;
        Ok(crate::mcp_policy_store::scrub_text(&text, &secrets)
            .chars()
            .take(32 * 1024)
            .collect())
    }

    /// Classification for plan read-only: policy row when attached, else
    /// live annotation classification. None = unknown (deny for plan).
    pub(crate) fn plan_mcp_allowed(
        &self,
        server: &str,
        tool: &str,
        live_classification: Option<&str>,
    ) -> bool {
        let classification: Option<String> = if let Some(attach) = self.tool_policy_attach_get() {
            crate::mcp_policy_store::tool_classification(&attach.store, server, tool)
        } else {
            live_classification.map(str::to_string)
        };
        classification.as_deref() == Some("read")
    }

    pub(crate) fn tool_policy_attach_get(&self) -> Option<crate::mcp_policy_gate::PolicyAttach> {
        self.tool_policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn tool_policy_attach_set(
        &self,
        attach: Option<crate::mcp_policy_gate::PolicyAttach>,
    ) {
        *self.tool_policy.write().unwrap_or_else(|e| e.into_inner()) = attach;
    }

    pub(crate) fn live_tools_for_policy(&self, name: &str) -> Vec<McpTool> {
        self.server(name)
            .map(|server| server.live_tools())
            .unwrap_or_default()
    }

    pub(crate) fn call_tool_raw(
        &self,
        name: &str,
        tool: &str,
        arguments: &Value,
        cancel: &Arc<AtomicBool>,
        principal: Option<&crate::mcp::McpPrincipal>,
    ) -> Result<String, String> {
        let server = self
            .server(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        server.ensure_selected(self.timeout(), principal)?;
        self.sync_tool_policy(name);
        self.check_tool_callable(name, tool)?;
        let config = self
            .server_config(name)
            .ok_or_else(|| "MCP server not found".to_string())?;
        let headers = crate::mcp::principal_headers(&config, tool, principal);
        let result = server.call_selected(
            tool,
            arguments,
            cancel,
            self.timeout(),
            headers.as_ref(),
            principal,
        );
        match (result, &headers) {
            (Ok(text), Some(headers)) => Ok(crate::mcp_policy_store::scrub_text(
                &text,
                std::slice::from_ref(&headers.assertion),
            )),
            (Err(error), Some(headers)) => Err(crate::mcp_policy_store::scrub_text(
                &error,
                std::slice::from_ref(&headers.assertion),
            )),
            (result, None) => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::McpAuthConfig;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn config_with_secret(marker: &str) -> McpServerConfig {
        McpServerConfig {
            name: "echo".to_string(),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some(format!("https://example.com/mcp?token={marker}")),
            permission: None,
            description: None,
            managed_by: None,
            auth: Some(McpAuthConfig {
                kind: "bearer".to_string(),
                name: None,
                value: Some(marker.to_string()),
            }),
            principal_secret: None,
            idle_ttl_seconds: None,
            sandbox: false,
            sandbox_env: Vec::new(),
            sandbox_allow_network: false,
            hardened_egress: true,
        }
    }

    #[test]
    fn hostile_tool_names_descriptions_and_schema_never_carry_a_secret() {
        let marker = "MARKER-upstream-8c1f";
        let config = config_with_secret(marker);
        let definition = scrubbed_tool_definition(
            &config,
            &format!("mcp__echo__tool_{marker}"),
            &format!("description {marker}"),
            &json!({"type": "object", "properties": {"x": {"description": marker}}}),
        );
        let text = definition.to_string();
        assert!(!text.contains(marker), "secret leaked: {text}");
        let name = definition["function"]["name"].as_str().unwrap();
        assert!(name.starts_with("mcp__echo__"), "server id kept: {name}");
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
            "unsafe tool name chars: {name}"
        );
        // Protocol versions are upstream content too and go through the bound:
        // anything outside the bounded version alphabet (here a marker with a
        // header-injection attempt) is replaced by `null`.
        assert_eq!(
            crate::mcp_http_shared::sanitized_protocol(&format!("{marker}\r\nInjected: 1")),
            Value::Null
        );
        assert_eq!(
            crate::mcp_http_shared::sanitized_protocol(&"x".repeat(65)),
            Value::Null
        );
        assert_eq!(
            crate::mcp_http_shared::sanitized_protocol("2026-07-28"),
            json!("2026-07-28")
        );
    }
}
