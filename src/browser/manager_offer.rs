//! Browser offer/gate helpers kept out of `manager.rs` (ratchet). This is a
//! child module of `browser::manager`, so it reaches the manager's private
//! fields exactly like the code it replaced.

use super::{BrowserManager, BROWSER_GATE_ERROR};
use crate::browser::config::role_can_use_browser;
use crate::browser::tools::{finalize_browser_error, is_browser_surface_name};
use crate::config::BrowserEngine;
use serde_json::Value;

impl BrowserManager {
    pub(crate) fn runtime_backend_name(&self) -> Option<String> {
        if self.config.browser.engine == BrowserEngine::Mcp {
            self.config.browser.server.clone()
        } else {
            None
        }
    }

    /// All gates that decide whether any browser tool exists. `plan` is
    /// excluded by classification; identity comes from the authenticated
    /// principal, not from tool arguments.
    pub fn available(&self, username: &str, agent: &str) -> bool {
        if !self.config.browser.enabled
            || !self.config.sandbox.allow_network
            || agent == "plan"
            || !role_can_use_browser(&self.config, username)
        {
            return false;
        }
        if self.config.browser.engine == BrowserEngine::Mcp {
            return self.config.browser.server.as_deref().is_some_and(|name| {
                self.mcp
                    .permission_allows(name, &self.config.permissions_for_user(username))
                    == Some(true)
            });
        }
        true
    }

    /// Whether the session's MCP subset (if any) still selects this browser
    /// backend. Only the external MCP engine is an MCP server; CDP calls are
    /// native browser calls and are not gated by the MCP subset (#117).
    pub(in crate::browser) fn subset_allows_backend(
        &self,
        session_servers: Option<&[String]>,
    ) -> bool {
        if self.config.browser.engine != BrowserEngine::Mcp {
            return true;
        }
        let Some(server) = self.config.browser.server.as_deref() else {
            return false;
        };
        session_servers.is_none_or(|selected| selected.iter().any(|name| name == server))
    }

    /// Strict definitions, identical for both backends. Empty when gated.
    pub fn tool_definitions(&self, username: &str, agent: &str) -> Vec<Value> {
        if !self.available(username, agent) {
            return Vec::new();
        }
        crate::browser::tools::browser_tool_definitions()
    }

    /// The shared surface owns every `browser_*` name: never advertise a
    /// second, potentially looser schema from an MCP server's `tools/list`.
    pub fn filter_mcp_definitions(&self, definitions: Vec<Value>) -> Vec<Value> {
        definitions
            .into_iter()
            .filter(|definition| {
                !is_browser_surface_name(definition["function"]["name"].as_str().unwrap_or(""))
            })
            .collect()
    }

    pub(super) fn gate_error(&self) -> String {
        finalize_browser_error(
            BROWSER_GATE_ERROR,
            &self.secrets,
            self.config.browser.max_text_bytes,
        )
    }
}
