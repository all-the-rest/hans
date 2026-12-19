//! The `mcp_config_propose` chat tool (#93), a child module of `agent` so it
//! can use the turn's owner, session and shared runtime state.
//!
//! The tool only PREPARES a typed, credential-free proposal against the
//! current state: it reads the operator config root (under the shared config
//! write lock) or the owner's user-server row, builds the hypothetical new
//! state, validates it with the same validators the write APIs use, and
//! stores an in-memory proposal bound to `(owner, hash)`, where the hash covers
//! the typed content plus the session id. It never writes configuration and
//! never touches a live connection. The owner (or an admin for the operator
//! configuration) confirms it over the HTTP API.
//!
//! Errors are fixed strings: no URL, description, credential or config value
//! is ever echoed into the tool result/transcript.

use super::Agent;
use crate::agents::AgentSpec;
use crate::config::valid_mcp_server_name;
use crate::db::{now_ms, Session};
use crate::json_diff::diff_paths;
use crate::mcp_proposals::{
    content_hash, operator_fingerprint, user_fingerprint, McpProposal, ProposalAction,
    ProposalTarget, PROPOSAL_TTL_MS,
};
use serde_json::{json, Value};

/// Tool calls prepare proposals, which are cheap but still bounded per user.
const PROPOSE_RATE_MAX: u32 = 10;
const PROPOSE_RATE_WINDOW_MS: u64 = 60_000;
/// Field-name cap for the stored diff/audit detail.
const MAX_FIELDS: usize = 32;

struct Proposed {
    target: ProposalTarget,
    action: ProposalAction,
    name: String,
    url: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
}

fn parse_args(args: &Value) -> Result<Proposed, String> {
    let invalid = || "invalid mcp_config_propose arguments".to_string();
    let object = args.as_object().ok_or_else(invalid)?;
    if object
        .keys()
        .any(|key| !crate::mcp_proposals::PROPOSE_ARG_KEYS.contains(&key.as_str()))
    {
        // Never echo the offending key: a caller may have smuggled a
        // credential into an unknown field.
        return Err(invalid());
    }
    let target = match object.get("target").and_then(Value::as_str) {
        Some("operator") => ProposalTarget::Operator,
        Some("user") => ProposalTarget::User,
        _ => return Err(invalid()),
    };
    let action = match object.get("action").and_then(Value::as_str) {
        Some("create") => ProposalAction::Create,
        Some("update") => ProposalAction::Update,
        Some("delete") => ProposalAction::Delete,
        _ => return Err(invalid()),
    };
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty() && name.len() <= 64 && valid_mcp_server_name(name))
        .ok_or_else(|| "invalid server name".to_string())?
        .to_string();
    let url = match object.get("url") {
        None | Some(Value::Null) => None,
        Some(Value::String(url)) => Some(url.clone()),
        Some(_) => return Err("invalid server url".to_string()),
    };
    let description = match object.get("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if crate::mcp_proposals::valid_description_value(text) => {
            Some(text.clone())
        }
        Some(_) => return Err("invalid description".to_string()),
    };
    let enabled = match object.get("enabled") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => return Err("invalid enabled".to_string()),
    };
    Ok(Proposed {
        target,
        action,
        name,
        url,
        description,
        enabled,
    })
}

/// Operator-target proposals run against the real config root and must pass
/// the FULL config parser on the hypothetical state. Returns the changed
/// field paths and the optional pre-state fingerprint.
fn operator_fields(
    agent: &Agent,
    username: &str,
    proposed: &Proposed,
) -> Result<(Vec<String>, Option<String>), String> {
    if !crate::admin_providers::is_admin(&agent.app_config, username) {
        return Err("admin role required for operator MCP configuration".to_string());
    }
    let invalid = "proposal would produce an invalid configuration";
    let _guard = crate::admin_providers::config_write_guard();
    let root = crate::mcp_admin::load_root_value(&agent.app_config)
        .map_err(|_| "MCP configuration is unavailable".to_string())?;
    match proposed.action {
        ProposalAction::Create => {
            if proposed.enabled.is_some() {
                return Err("enabled is only valid for an update proposal".to_string());
            }
            let body = json!({
                "name": proposed.name,
                "transport": "url",
                "url": proposed.url,
                "description": proposed.description,
            });
            let server = crate::mcp_admin::validate_create_body(&body)?;
            if agent.mcp.server_config(&server.name).is_some() {
                return Err("MCP server already exists".to_string());
            }
            match crate::user_mcp_store::exists_any_owner(&agent.store, &server.name) {
                Ok(false) => {}
                Ok(true) => return Err("MCP server already exists".to_string()),
                Err(_) => return Err(invalid.to_string()),
            }
            let mut after = root.clone();
            crate::mcp_config_write::apply_create_to_root(
                &mut after,
                crate::mcp_admin::entry_value(&server),
            )
            .map_err(|_| invalid.to_string())?;
            crate::config::validate_config(&after, "mcp-proposal")
                .map_err(|_| invalid.to_string())?;
            // A create is proposed against "absent"; a same-named server
            // appearing meanwhile is caught by the create path's conflict.
            Ok((diff_paths(&root, &after, MAX_FIELDS), None))
        }
        ProposalAction::Delete => {
            if proposed.url.is_some()
                || proposed.description.is_some()
                || proposed.enabled.is_some()
            {
                return Err(
                    "a delete proposal must not carry url, description or enabled".to_string(),
                );
            }
            if agent.mcp.server_config(&proposed.name).is_none() {
                return Err("unknown MCP server".to_string());
            }
            // Pre-state: the exact entry this proposal was computed against.
            // A recreated/updated same-named server makes the approve a 409.
            let pre_state = root
                .get("mcp")
                .and_then(|mcp| mcp.get("servers"))
                .and_then(Value::as_array)
                .and_then(|servers| {
                    servers.iter().find(|entry| {
                        entry.get("name").and_then(Value::as_str) == Some(proposed.name.as_str())
                    })
                })
                .map(operator_fingerprint);
            let mut after = root.clone();
            match crate::mcp_config_write::apply_delete_to_root(&mut after, &proposed.name) {
                Ok(crate::mcp_config_write::DeleteOutcome::Removed) => {}
                Ok(crate::mcp_config_write::DeleteOutcome::OperatorManaged) => {
                    return Err("server is operator-managed".to_string())
                }
                Ok(crate::mcp_config_write::DeleteOutcome::NotFound) | Err(_) => {
                    return Err("unknown MCP server".to_string())
                }
            }
            crate::config::validate_config(&after, "mcp-proposal")
                .map_err(|_| invalid.to_string())?;
            Ok((diff_paths(&root, &after, MAX_FIELDS), pre_state))
        }
        ProposalAction::Update => {
            Err("operator MCP servers can only be created or deleted".to_string())
        }
    }
}

/// User-target proposals act on the owner's own row through the same store
/// and egress validators as the #103 API. Returns the changed field names
/// and the optional pre-state fingerprint.
///
/// Every read happens under `CONFIG_WRITE_LOCK`, the same guard every #103
/// write holds, so the row and its fingerprint come from one consistent
/// state instead of two reads that could describe different rows.
fn user_fields(
    agent: &Agent,
    username: &str,
    proposed: &Proposed,
) -> Result<(Vec<String>, Option<String>), String> {
    if !agent.mcp.user_servers_enabled() {
        return Err("user MCP servers are disabled".to_string());
    }
    let _guard = crate::admin_providers::config_write_guard();
    let store = &agent.store;
    let describe = crate::mcp_proposals::valid_description_value;
    match proposed.action {
        ProposalAction::Create => {
            if agent.mcp.server_config(&proposed.name).is_some() {
                return Err("MCP server name is reserved".to_string());
            }
            match crate::user_mcp_store::exists(store, username, &proposed.name) {
                Ok(false) => {}
                Ok(true) => return Err("user MCP server already exists".to_string()),
                Err(_) => return Err("user MCP server state is unavailable".to_string()),
            }
            match crate::user_mcp_store::count_for(store, username) {
                Ok(count) if count < crate::user_mcp_store::MAX_SERVERS_PER_USER => {}
                Ok(_) => return Err("user MCP server quota exceeded".to_string()),
                Err(_) => return Err("user MCP server state is unavailable".to_string()),
            }
            let url = proposed.url.as_deref().ok_or("invalid server url")?;
            crate::mcp_egress::validate_url(url).map_err(|_| "invalid server url".to_string())?;
            if proposed
                .description
                .as_deref()
                .is_some_and(|text| !describe(text))
            {
                return Err("invalid description".to_string());
            }
            if proposed.enabled.is_some() {
                return Err("enabled is only valid for an update proposal".to_string());
            }
            let mut fields = vec!["server.name".to_string(), "server.url".to_string()];
            if proposed.description.is_some() {
                fields.push("server.description".to_string());
            }
            Ok((fields, None))
        }
        ProposalAction::Update => {
            let current = crate::user_mcp_store::config_for(store, username, &proposed.name)
                .map_err(|_| "user MCP server state is unavailable".to_string())?
                .ok_or("unknown user MCP server")?;
            let row = crate::user_mcp_store::list(store, username)
                .map_err(|_| "user MCP server state is unavailable".to_string())?
                .into_iter()
                .find(|row| row.name == proposed.name)
                .ok_or("unknown user MCP server")?;
            let enabled = row.enabled;
            let mut fields = Vec::new();
            if let Some(url) = proposed.url.as_deref() {
                crate::mcp_egress::validate_url(url)
                    .map_err(|_| "invalid server url".to_string())?;
                if current.url.as_deref() != Some(url) {
                    fields.push("server.url".to_string());
                }
            }
            if let Some(text) = proposed.description.as_deref() {
                if !describe(text) {
                    return Err("invalid description".to_string());
                }
                if current.description.as_deref() != Some(text) {
                    fields.push("server.description".to_string());
                }
            }
            if let Some(value) = proposed.enabled {
                if value != enabled {
                    fields.push("server.enabled".to_string());
                }
            }
            if fields.is_empty() {
                return Err("proposal changes nothing".to_string());
            }
            // Pre-state: the row version this proposal was computed against;
            // any write meanwhile (here or by the #103 routes) is a 409.
            Ok((fields, Some(user_fingerprint(row.updated_at))))
        }
        ProposalAction::Delete => {
            if proposed.url.is_some()
                || proposed.description.is_some()
                || proposed.enabled.is_some()
            {
                return Err(
                    "a delete proposal must not carry url, description or enabled".to_string(),
                );
            }
            let row = crate::user_mcp_store::list(store, username)
                .map_err(|_| "user MCP server state is unavailable".to_string())?
                .into_iter()
                .find(|row| row.name == proposed.name)
                .ok_or("unknown user MCP server")?;
            Ok((
                vec!["server".to_string()],
                Some(user_fingerprint(row.updated_at)),
            ))
        }
    }
}

impl Agent {
    /// Dispatch for the `mcp_config_propose` chat tool. `spec` is the session
    /// agent: `plan` never carries the tool, and the check is repeated here so
    /// a hallucinated call cannot bypass the offer-time filter.
    pub(crate) fn mcp_config_propose_tool(
        &self,
        session: &Session,
        username: &str,
        spec: &AgentSpec,
        args: &Value,
    ) -> Result<String, String> {
        if !spec.tools.contains(&"mcp_config_propose") {
            return Err(format!(
                "tool 'mcp_config_propose' is not available to the {} agent",
                spec.id
            ));
        }
        if let Err(retry_after_ms) = self.limiter.check(
            &format!("mcp_proposal_propose:{username}"),
            PROPOSE_RATE_MAX,
            PROPOSE_RATE_WINDOW_MS,
            now_ms().max(0) as u64,
        ) {
            return Err(format!(
                "proposal rate limit exceeded; retry in {retry_after_ms} ms"
            ));
        }
        let proposed = parse_args(args)?;
        let (fields, pre_state) = match proposed.target {
            ProposalTarget::Operator => operator_fields(self, username, &proposed)?,
            ProposalTarget::User => user_fields(self, username, &proposed)?,
        };
        let hash = content_hash(
            username,
            &session.id,
            proposed.target,
            proposed.action,
            &proposed.name,
            proposed.url.as_deref(),
            proposed.description.as_deref(),
            proposed.enabled,
        );
        let now = now_ms();
        let id = crate::db::random_id("prop_");
        let proposal = McpProposal::new(
            id.clone(),
            username.to_string(),
            session.id.clone(),
            proposed.target,
            proposed.action,
            proposed.name.clone(),
            proposed.url.clone(),
            proposed.description.clone(),
            proposed.enabled,
            fields.clone(),
            pre_state,
            hash.clone(),
            now,
        );
        self.proposals
            .propose(proposal, now)
            .map_err(str::to_string)?;
        self.store.audit_best_effort(
            username,
            "mcp.config_proposal.propose",
            &format!(
                "{id}:{}:{}:{}",
                proposed.target.as_str(),
                proposed.action.as_str(),
                fields.join(",")
            ),
            None,
        );
        self.events.publish(
            username,
            "mcp.config_proposal",
            json!({
                "action": "proposed",
                "id": id,
                "target": proposed.target.as_str(),
                "status": "pending",
            }),
        );
        Ok(format!(
            "MCP configuration proposal {id} prepared (target={}, action={}, server={}).\n\
             Changed fields: {}\n\
             Content hash: {hash}\n\
             Expires in {} seconds. Confirm with POST /api/mcp/config-proposals/{id}/approve \
             {{\"hash\":\"{hash}\"}} or decline with POST /api/mcp/config-proposals/{id}/deny.",
            proposed.target.as_str(),
            proposed.action.as_str(),
            proposed.name,
            fields.join(", "),
            PROPOSAL_TTL_MS / 1000,
        ))
    }
}
