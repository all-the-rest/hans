//! Apply path for confirmed MCP configuration proposals (#93), split from
//! `mcp_proposal_http.rs` (ratchet).
//!
//! Every apply re-checks the live state first: a proposal computed against a
//! row or config entry that changed meanwhile is discarded with `Gone`
//! (`409`), while a transient store/config error is `Internal` (`500`) and
//! leaves the proposal pending for a retry. Operator writes go through the
//! same `mcp_admin` core (and audit literals) as the direct admin routes; user
//! writes through the #103 store and reconcile, writing the same per-resource
//! audit row and event.

use crate::admin_providers::config_write_guard;
use crate::http::App;
use crate::mcp_admin::{AdminWriteError, NewServer};
use crate::mcp_proposals::{
    operator_fingerprint, user_fingerprint, McpProposal, ProposalAction, ProposalTarget,
};
use crate::user_mcp_store::{NewUserServer, UserServerInfo, UserServerPatch};
use serde_json::Value;

/// Why an approved proposal could not be applied. `Gone` = the state drifted
/// since it was prepared (the proposal is discarded, fixed `409`);
/// `Internal` keeps it pending for a retry.
pub(super) enum ApplyError {
    Gone,
    Internal,
}

fn map_admin_error(error: AdminWriteError) -> ApplyError {
    match error {
        AdminWriteError::Conflict(_) => ApplyError::Gone,
        _ => ApplyError::Internal,
    }
}

fn map_config_read(error: AdminWriteError) -> ApplyError {
    match error {
        // No config path: an operator server cannot exist any more.
        AdminWriteError::Unavailable => ApplyError::Gone,
        _ => ApplyError::Internal,
    }
}

/// The operator config entry with this name, if any.
fn operator_entry(root: &Value, name: &str) -> Option<Value> {
    root.get("mcp")?
        .get("servers")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
        .cloned()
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
            let root = crate::mcp_admin::load_root_value(&app.config).map_err(map_config_read)?;
            match operator_entry(&root, &server.name) {
                // A retry after a partial failure: the config was written but
                // the runtime registration failed. Converge instead of
                // answering 500 on the duplicate entry forever.
                Some(entry) if entry == crate::mcp_admin::entry_value(&server) => {
                    if app.mcp.server_config(&server.name).is_none() {
                        app.mcp
                            .add_server(crate::mcp_admin::manager_config(&server), &["general"])
                            .map_err(|_| ApplyError::Internal)?;
                    }
                }
                // A same-named server with other content appeared: drift.
                Some(_) => return Err(ApplyError::Gone),
                None => {
                    if app.mcp.server_config(&server.name).is_some() {
                        return Err(ApplyError::Gone);
                    }
                    crate::mcp_admin::create_server_locked(app, &server)
                        .map_err(map_admin_error)?;
                }
            }
            app.store.audit_best_effort(
                username,
                crate::mcp_admin::AUDIT_CREATE,
                &proposal.name,
                ip,
            );
            Ok(())
        }
        ProposalAction::Delete => {
            let _guard = config_write_guard();
            let root = crate::mcp_admin::load_root_value(&app.config).map_err(map_config_read)?;
            match operator_entry(&root, &proposal.name) {
                Some(entry) => {
                    if proposal
                        .pre_state
                        .as_deref()
                        .is_some_and(|expected| expected != operator_fingerprint(&entry))
                    {
                        return Err(ApplyError::Gone);
                    }
                }
                // Root entry gone (deleted meanwhile, or a recreated server
                // was removed again): a clean 409, never a 500 left pending.
                None => return Err(ApplyError::Gone),
            }
            crate::mcp_admin::delete_server_locked(app, &proposal.name).map_err(map_admin_error)?;
            app.store.audit_best_effort(
                username,
                crate::mcp_admin::AUDIT_DELETE,
                &proposal.name,
                ip,
            );
            Ok(())
        }
        ProposalAction::Update => Err(ApplyError::Gone),
    }
}

fn user_row(app: &App, username: &str, name: &str) -> Result<Option<UserServerInfo>, ApplyError> {
    crate::user_mcp_store::list(&app.store, username)
        .map(|rows| rows.into_iter().find(|row| row.name == name))
        .map_err(|_| ApplyError::Internal)
}

/// Drift check for update/delete: the row must still exist in exactly the
/// version the proposal was computed against.
fn check_user_pre_state(
    app: &App,
    proposal: &McpProposal,
    username: &str,
) -> Result<Option<UserServerInfo>, ApplyError> {
    let row = user_row(app, username, &proposal.name)?;
    match (&proposal.pre_state, &row) {
        (_, None) => Err(ApplyError::Gone),
        (Some(expected), Some(info)) if *expected == user_fingerprint(info.updated_at) => Ok(row),
        (Some(_), Some(_)) => Err(ApplyError::Gone),
        (None, Some(_)) => Ok(row),
    }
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
    let mut updated: Option<UserServerInfo> = None;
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
            match crate::user_mcp_store::insert(&app.store, username, &new) {
                Ok(_) => {}
                // The row appeared meanwhile: genuine drift.
                Err(error) if error == "user MCP server already exists" => {
                    return Err(ApplyError::Gone)
                }
                // Quota race, DB error: retryable, the proposal stays pending.
                Err(_) => return Err(ApplyError::Internal),
            }
        }
        ProposalAction::Update => {
            check_user_pre_state(app, proposal, username)?;
            let patch = UserServerPatch {
                url: proposal.url.as_deref(),
                description: proposal.description.as_deref().map(Some),
                enabled: proposal.enabled,
            };
            match crate::user_mcp_store::update(&app.store, username, &proposal.name, &patch) {
                Ok(Some(info)) => updated = Some(info),
                Ok(None) => return Err(ApplyError::Gone),
                Err(_) => return Err(ApplyError::Internal),
            }
        }
        ProposalAction::Delete => {
            check_user_pre_state(app, proposal, username)?;
            match crate::user_mcp_store::delete(&app.store, username, &proposal.name) {
                Ok(true) => {
                    if let Some(entry) = app.mcp.take_user_server(username, &proposal.name) {
                        retired.push(entry);
                    }
                }
                Ok(false) => return Err(ApplyError::Gone),
                Err(_) => return Err(ApplyError::Internal),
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

pub(super) fn apply(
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
