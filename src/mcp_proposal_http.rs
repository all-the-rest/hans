//! HTTP confirmation surface for agent-proposed MCP configuration changes
//! (#93, Phase 1).
//!
//! The agent prepares a proposal with the `mcp_config_propose` tool; nothing
//! is written until the owner confirms it here. Routes (all authenticated,
//! owner-scoped, base `/api/mcp/config-proposals`):
//!
//! - `GET  /api/mcp/config-proposals`          own active proposals
//! - `GET  /api/mcp/config-proposals/:id`      one own proposal
//! - `POST /api/mcp/config-proposals/:id/approve`  `{"hash": "<sha256>"}`
//! - `POST /api/mcp/config-proposals/:id/deny`     explicit no-op
//!
//! A foreign or unknown id is the same `404`. The confirmation must repeat
//! the proposal hash (`409` on mismatch), is idempotent after the first
//! application and answers `410` once the short TTL expired. Operator-target
//! proposals require the admin role at propose AND approve time; user-target
//! proposals act only on the caller's own rows through the #103 store and
//! reconcile path. The proposal view never contains a URL, description or
//! credential - only ids, field names and status.

use crate::admin_providers::{config_write_guard, is_admin};
use crate::http::App;
use crate::mcp_admin::{AdminWriteError, NewServer};
use crate::mcp_proposals::{Claim, Deny, Finish, McpProposal, ProposalAction, ProposalTarget};
use crate::user_mcp_store::{NewUserServer, UserServerPatch};
use serde_json::{json, Value};

pub const BASE: &str = "/api/mcp/config-proposals";
const RATE_WINDOW_MS: u64 = 60_000;
const CONFIRM_RATE_MAX: u32 = 10;

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub retry_after_ms: Option<u64>,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        body,
        retry_after_ms: None,
    }
}

fn error(status: u16, tag: &str, message: &str) -> Reply {
    reply(status, json!({"_tag": tag, "message": message}))
}

fn bad_request(message: &str) -> Reply {
    error(400, "BadRequest", message)
}

fn not_found() -> Reply {
    error(404, "NotFoundError", "Not found")
}

fn method_not_allowed() -> Reply {
    error(405, "MethodNotAllowed", "method not allowed")
}

fn conflict(message: &str) -> Reply {
    error(409, "Conflict", message)
}

fn gone() -> Reply {
    error(410, "Gone", "proposal expired")
}

fn internal() -> Reply {
    error(500, "InternalError", "internal error")
}

fn rate_limit(app: &App, username: &str) -> Result<(), Reply> {
    match app.limiter.check(
        &format!("mcp_proposal_confirm:{username}"),
        CONFIRM_RATE_MAX,
        RATE_WINDOW_MS,
        crate::db::now_ms().max(0) as u64,
    ) {
        Ok(()) => Ok(()),
        Err(retry_after_ms) => Err(Reply {
            status: 429,
            body: crate::http_io::rate_limited_body(),
            retry_after_ms: Some(retry_after_ms),
        }),
    }
}

fn list(app: &App, username: &str) -> Reply {
    let now = crate::db::now_ms();
    let data = app.agent.mcp_proposals().list(username, now);
    reply(200, json!({"data": data}))
}

fn get(app: &App, username: &str, id: &str) -> Reply {
    let now = crate::db::now_ms();
    match app.agent.mcp_proposals().get(username, id, now) {
        Some(view) => reply(200, view),
        None => not_found(),
    }
}

/// Strict `{"hash": "<64 hex>"}`; the hash is normalized to lowercase.
fn parse_hash(payload: &Value) -> Result<String, ()> {
    let object = payload.as_object().ok_or(())?;
    if object.len() != 1 {
        return Err(());
    }
    let hash = object.get("hash").and_then(Value::as_str).ok_or(())?;
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(());
    }
    Ok(hash.to_ascii_lowercase())
}

/// Why an approved proposal could not be applied. `Gone` = the state drifted
/// since it was prepared (the proposal is discarded, fixed `409`);
/// `Internal` keeps it pending for a retry.
enum ApplyError {
    Gone,
    Internal,
}

fn map_admin_error(error: AdminWriteError) -> ApplyError {
    match error {
        AdminWriteError::Conflict(_) => ApplyError::Gone,
        _ => ApplyError::Internal,
    }
}

fn apply_operator(
    app: &App,
    proposal: &McpProposal,
    username: &str,
    ip: Option<&str>,
) -> Result<(), ApplyError> {
    match proposal.action {
        ProposalAction::Create => {
            let server = NewServer {
                name: proposal.name.clone(),
                description: proposal.description.clone(),
                url: proposal.url.clone().ok_or(ApplyError::Gone)?,
                auth: crate::config::McpAuthConfig {
                    kind: "none".to_string(),
                    name: None,
                    value: None,
                },
            };
            let _guard = config_write_guard();
            crate::mcp_admin::create_server_locked(app, &server).map_err(map_admin_error)?;
            app.store
                .audit_best_effort(username, "mcp.server.create", &proposal.name, ip);
        }
        ProposalAction::Delete => {
            if app.mcp.server_config(&proposal.name).is_none() {
                return Err(ApplyError::Gone);
            }
            let _guard = config_write_guard();
            crate::mcp_admin::delete_server_locked(app, &proposal.name).map_err(map_admin_error)?;
            app.store
                .audit_best_effort(username, "mcp.server.delete", &proposal.name, ip);
        }
        ProposalAction::Update => return Err(ApplyError::Gone),
    }
    Ok(())
}

/// Apply one user-target proposal through the #103 store, then reconcile the
/// owner runtime under the shared config lock. A failed reconcile never fails
/// the confirmation: the persisted row is the truth and the runtime converges
/// on the next successful reconcile. On success it writes the same
/// `mcp.user_server.*` audit row and `mcp.user_server` event as the #103
/// routes.
fn apply_user(
    app: &App,
    proposal: &McpProposal,
    username: &str,
    ip: Option<&str>,
) -> Result<(), ApplyError> {
    let guard = config_write_guard();
    let mut retired: Vec<crate::mcp::user_servers::RetiredServers> = Vec::new();
    let mut updated: Option<crate::user_mcp_store::UserServerInfo> = None;
    match proposal.action {
        ProposalAction::Create => {
            let url = proposal.url.as_deref().ok_or(ApplyError::Gone)?;
            if app.mcp.server_config(&proposal.name).is_some() {
                return Err(ApplyError::Gone);
            }
            let new = NewUserServer {
                name: &proposal.name,
                url,
                description: proposal.description.as_deref(),
                enabled: true,
                auth: None,
            };
            crate::user_mcp_store::insert(&app.store, username, &new)
                .map_err(|_| ApplyError::Gone)?;
        }
        ProposalAction::Update => {
            let patch = UserServerPatch {
                url: proposal.url.as_deref(),
                description: proposal.description.as_deref().map(Some),
                enabled: proposal.enabled,
            };
            match crate::user_mcp_store::update(&app.store, username, &proposal.name, &patch) {
                Ok(Some(info)) => updated = Some(info),
                _ => return Err(ApplyError::Gone),
            }
        }
        ProposalAction::Delete => {
            match crate::user_mcp_store::delete(&app.store, username, &proposal.name) {
                Ok(true) => {
                    if let Some(entry) = app.mcp.take_user_server(username, &proposal.name) {
                        retired.push(entry);
                    }
                }
                _ => return Err(ApplyError::Gone),
            }
        }
    }
    let mut reconciled = true;
    match app.reconcile_user_servers_locked() {
        Ok(entries) => retired.push(entries),
        Err(_) => reconciled = false,
    }
    drop(guard);
    drop(retired);
    // The per-resource trail is never bypassed by applying through a proposal:
    // same audit action and event payload as the #103 create/update/delete.
    match proposal.action {
        ProposalAction::Create => {
            app.store
                .audit_best_effort(username, "mcp.user_server.create", &proposal.name, ip);
            crate::user_mcp_http::publish(app, username, "created", &proposal.name, "registered");
        }
        ProposalAction::Update => {
            app.store
                .audit_best_effort(username, "mcp.user_server.update", &proposal.name, ip);
            let status = updated
                .as_ref()
                .map(|info| crate::user_mcp_http::info_json(app, username, info))
                .and_then(|entry| entry["status"].as_str().map(str::to_string))
                .unwrap_or_else(|| "unknown".to_string());
            crate::user_mcp_http::publish(app, username, "updated", &proposal.name, &status);
        }
        ProposalAction::Delete => {
            app.store
                .audit_best_effort(username, "mcp.user_server.delete", &proposal.name, ip);
            crate::user_mcp_http::publish(app, username, "deleted", &proposal.name, "removed");
        }
    }
    if !reconciled {
        eprintln!("hans: user MCP servers could not be reconciled after a proposal; runtime keeps the previous state until the next successful reconcile");
    }
    Ok(())
}

fn apply(
    app: &App,
    proposal: &McpProposal,
    username: &str,
    ip: Option<&str>,
) -> Result<(), ApplyError> {
    match proposal.target {
        ProposalTarget::Operator => apply_operator(app, proposal, username, ip),
        ProposalTarget::User => apply_user(app, proposal, username, ip),
    }
}

fn approve(app: &App, username: &str, id: &str, payload: &Value, ip: Option<&str>) -> Reply {
    if let Err(limited) = rate_limit(app, username) {
        return limited;
    }
    let Ok(hash) = parse_hash(payload) else {
        return bad_request("invalid proposal hash");
    };
    let now = crate::db::now_ms();
    let registry = app.agent.mcp_proposals();
    match registry.claim(username, id, &hash, now) {
        Claim::NotFound => not_found(),
        Claim::HashMismatch => conflict("proposal hash does not match"),
        Claim::Busy => conflict("proposal is being applied"),
        Claim::Expired(name) => {
            app.store.audit_best_effort(
                username,
                "mcp.config_proposal.approve",
                &format!("{id}:{name}:expired"),
                ip,
            );
            gone()
        }
        Claim::Applied(view) => {
            // Idempotent repeat: the change was applied exactly once.
            reply(200, view)
        }
        Claim::Pending(proposal) => {
            if proposal.target == ProposalTarget::Operator && !is_admin(&app.config, username) {
                registry.finish(id, Finish::Retry);
                return error(403, "ForbiddenError", "admin role required");
            }
            if proposal.target == ProposalTarget::User && !app.mcp.user_servers_enabled() {
                registry.finish(id, Finish::Retry);
                return reply(403, crate::user_mcp_http::kill_switch_body());
            }
            match apply(app, &proposal, username, ip) {
                Ok(()) => {
                    registry.finish(id, Finish::Applied);
                    app.store.audit_best_effort(
                        username,
                        "mcp.config_proposal.approve",
                        &format!("{id}:{}:applied", proposal.name),
                        ip,
                    );
                    app.events.publish(
                        username,
                        "mcp.config_proposal",
                        json!({
                            "action": "approved",
                            "id": id,
                            "target": proposal.target.as_str(),
                            "status": "applied",
                        }),
                    );
                    let view = registry
                        .get(username, id, now)
                        .unwrap_or_else(|| json!({"id": id, "status": "applied"}));
                    reply(200, view)
                }
                Err(ApplyError::Gone) => {
                    registry.discard(id);
                    app.store.audit_best_effort(
                        username,
                        "mcp.config_proposal.approve",
                        &format!("{id}:{}:stale", proposal.name),
                        ip,
                    );
                    conflict("proposal no longer applies")
                }
                Err(ApplyError::Internal) => {
                    registry.finish(id, Finish::Retry);
                    internal()
                }
            }
        }
    }
}

fn deny(app: &App, username: &str, id: &str, ip: Option<&str>) -> Reply {
    if let Err(limited) = rate_limit(app, username) {
        return limited;
    }
    let now = crate::db::now_ms();
    match app.agent.mcp_proposals().deny(username, id, now) {
        Deny::Denied(target, name) => {
            app.store.audit_best_effort(
                username,
                "mcp.config_proposal.deny",
                &format!("{id}:{name}:denied"),
                ip,
            );
            app.events.publish(
                username,
                "mcp.config_proposal",
                json!({
                    "action": "denied",
                    "id": id,
                    "target": target.as_str(),
                    "status": "denied",
                }),
            );
            reply(200, json!({"id": id, "status": "denied"}))
        }
        Deny::Applied => reply(200, json!({"id": id, "status": "applied"})),
        Deny::Busy => conflict("proposal is being applied"),
        Deny::Expired(name) => {
            app.store.audit_best_effort(
                username,
                "mcp.config_proposal.deny",
                &format!("{id}:{name}:expired"),
                ip,
            );
            gone()
        }
        Deny::NotFound => not_found(),
    }
}

/// Method check for a matched route shape, run before body parsing: a wrong
/// method on a known path is a `405`, never a `400` from JSON parsing.
pub(crate) fn precheck_method(path: &str, method: &str) -> Option<Reply> {
    let path = path.trim_end_matches('/');
    let allowed: &[&str] = if path == BASE {
        &["GET"]
    } else {
        let rest = path.strip_prefix(BASE)?.strip_prefix('/')?;
        let (raw_id, tail) = match rest.split_once('/') {
            Some((raw, tail)) => (raw, tail),
            None => (rest, ""),
        };
        crate::http_path::decode_segment(raw_id)?;
        match tail {
            "" => &["GET"],
            "approve" | "deny" => &["POST"],
            _ => return None,
        }
    };
    if allowed.contains(&method) {
        None
    } else {
        Some(method_not_allowed())
    }
}

/// Dispatch entry; the router authenticates before calling this.
pub fn handle(
    app: &App,
    path: &str,
    method: &str,
    payload: &Value,
    username: &str,
    ip: Option<&str>,
) -> Reply {
    let path = path.trim_end_matches('/');
    if path == BASE {
        return match method {
            "GET" => list(app, username),
            _ => method_not_allowed(),
        };
    }
    let Some(rest) = path
        .strip_prefix(BASE)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return not_found();
    };
    let (raw_id, tail) = match rest.split_once('/') {
        Some((raw, tail)) => (raw, tail),
        None => (rest, ""),
    };
    let Some(id) = crate::http_path::decode_segment(raw_id) else {
        return not_found();
    };
    match tail {
        "" => match method {
            "GET" => get(app, username, &id),
            _ => method_not_allowed(),
        },
        "approve" => match method {
            "POST" => approve(app, username, &id, payload, ip),
            _ => method_not_allowed(),
        },
        "deny" => match method {
            "POST" => deny(app, username, &id, ip),
            _ => method_not_allowed(),
        },
        _ => not_found(),
    }
}

#[cfg(test)]
#[path = "mcp_proposal_tests.rs"]
mod tests;
