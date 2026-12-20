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

#[path = "mcp_proposal_audit.rs"]
mod audit;
use audit::audit_once;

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
                // The server already exists with exactly the proposed content:
                // a retry after a partial apply, or an identical create through
                // the admin route. Complete the same invariants as the normal
                // create path (reservation, policy seed, runtime registration)
                // idempotently and never duplicate the create audit row.
                Some(entry) if entry == crate::mcp_admin::entry_value(&server) => {
                    crate::mcp_admin::ensure_created_server(app, &server, || Ok(()))
                        .map_err(map_admin_error)?;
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
            audit_once(app, proposal, username, ip).map_err(|_| ApplyError::Internal)?;
            Ok(())
        }
        ProposalAction::Delete => {
            let _guard = config_write_guard();
            let root = crate::mcp_admin::load_root_value(&app.config).map_err(map_config_read)?;
            // Fail closed: a delete proposal without a pre-state can never
            // prove the entry it was computed against.
            let expected = proposal.pre_state.as_deref().ok_or(ApplyError::Gone)?;
            match operator_entry(&root, &proposal.name) {
                Some(entry) => {
                    if expected != operator_fingerprint(&entry) {
                        return Err(ApplyError::Gone);
                    }
                    crate::mcp_admin::delete_server_locked(app, &proposal.name)
                        .map_err(map_admin_error)?;
                }
                // Root entry gone: a crash retry after the config write (the
                // runtime removal or audit row may be missing), or a delete
                // that happened meanwhile. Converge on the already-deleted
                // state - the audit dedupe below makes sure the per-resource
                // row exists exactly once instead of discarding the proposal.
                None => {
                    app.mcp.remove_server(&proposal.name);
                    // The converging arm skips `delete_server_locked`, so an
                    // operator policy row left behind by a crash after the
                    // config write would survive. Best effort and idempotent:
                    // a missing row is not an error.
                    let _ = crate::mcp_policy_store::delete_server(&app.store, &proposal.name);
                }
            }
            audit_once(app, proposal, username, ip).map_err(|_| ApplyError::Internal)?;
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
/// version the proposal was computed against. A proposal without a pre-state
/// can never prove that, so it fails closed.
fn check_user_pre_state(
    app: &App,
    proposal: &McpProposal,
    username: &str,
) -> Result<Option<UserServerInfo>, ApplyError> {
    let row = user_row(app, username, &proposal.name)?;
    match (&proposal.pre_state, &row) {
        (Some(expected), Some(info)) if *expected == user_fingerprint(info.updated_at) => Ok(row),
        _ => Err(ApplyError::Gone),
    }
}

/// Whether the owner's row already carries exactly the values an update
/// proposal would write. Used to converge a crash retry (row written, outcome
/// never recorded) instead of discarding the change and losing its audit row.
/// Only the fields the proposal set are compared: its patch never touched the
/// others.
fn user_update_already_applied(
    app: &App,
    proposal: &McpProposal,
    username: &str,
) -> Result<Option<UserServerInfo>, ApplyError> {
    let Some(row) = user_row(app, username, &proposal.name)? else {
        return Ok(None);
    };
    if proposal
        .enabled
        .is_some_and(|enabled| row.enabled != enabled)
    {
        return Ok(None);
    }
    if let Some(description) = proposal.description.as_deref() {
        if row.description.as_deref() != Some(description) {
            return Ok(None);
        }
    }
    if let Some(url) = proposal.url.as_deref() {
        let config = crate::user_mcp_store::config_for(&app.store, username, &proposal.name)
            .map_err(|_| ApplyError::Internal)?;
        if config.and_then(|config| config.url).as_deref() != Some(url) {
            return Ok(None);
        }
    }
    Ok(Some(row))
}

/// Whether the owner's existing row is exactly the server a create proposal
/// would insert. Used to converge a crash retry (row inserted, outcome never
/// recorded) instead of discarding the created row.
fn user_create_already_applied(
    app: &App,
    proposal: &McpProposal,
    username: &str,
    url: &str,
) -> Result<bool, ApplyError> {
    let Some(row) = user_row(app, username, &proposal.name)? else {
        return Ok(false);
    };
    if !row.enabled || row.description.as_deref() != proposal.description.as_deref() {
        return Ok(false);
    }
    let config = crate::user_mcp_store::config_for(&app.store, username, &proposal.name)
        .map_err(|_| ApplyError::Internal)?;
    Ok(config.is_some_and(|config| config.url.as_deref() == Some(url) && config.auth.is_none()))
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
                // Crash retry: the row may already be the one this proposal
                // would create (inserted before the outcome was recorded).
                // Converge on an exact match; anything else is genuine drift.
                Err(error) if error == "user MCP server already exists" => {
                    if !user_create_already_applied(app, proposal, username, url)? {
                        return Err(ApplyError::Gone);
                    }
                }
                // Quota race, DB error: retryable, the proposal stays pending.
                Err(_) => return Err(ApplyError::Internal),
            }
        }
        ProposalAction::Update => match check_user_pre_state(app, proposal, username) {
            Ok(_) => {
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
            // Crash retry: the row may already carry the proposed values
            // (written before the outcome was recorded). Converge on an exact
            // match; anything else is genuine drift. Without a pre-state
            // nothing proves the row was ever ours, so it fails closed.
            Err(ApplyError::Gone) if proposal.pre_state.is_some() => {
                match user_update_already_applied(app, proposal, username)? {
                    Some(info) => updated = Some(info),
                    None => return Err(ApplyError::Gone),
                }
            }
            Err(error) => return Err(error),
        },
        ProposalAction::Delete => match check_user_pre_state(app, proposal, username) {
            Ok(_) => match crate::user_mcp_store::delete(&app.store, username, &proposal.name) {
                Ok(true) => {
                    if let Some(entry) = app.mcp.take_user_server(username, &proposal.name) {
                        retired.push(entry);
                    }
                }
                Ok(false) => return Err(ApplyError::Gone),
                Err(_) => return Err(ApplyError::Internal),
            },
            // Crash retry: the row is already gone. A still-existing row
            // under another version is genuine drift, never converged over,
            // and without a pre-state nothing proves the row was ever ours.
            Err(ApplyError::Gone) if proposal.pre_state.is_some() => {
                if user_row(app, username, &proposal.name)?.is_some() {
                    return Err(ApplyError::Gone);
                }
                if let Some(entry) = app.mcp.take_user_server(username, &proposal.name) {
                    retired.push(entry);
                }
            }
            Err(error) => return Err(error),
        },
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
    // Every action can converge after a crash retry, so `audit_once` writes the
    // row exactly once no matter how often the apply is repeated.
    match proposal.action {
        ProposalAction::Create => {
            audit_once(app, proposal, username, ip).map_err(|_| ApplyError::Internal)?;
            crate::user_mcp_http::publish(app, username, "created", &proposal.name, "registered");
        }
        ProposalAction::Update => {
            audit_once(app, proposal, username, ip).map_err(|_| ApplyError::Internal)?;
            let status = updated
                .as_ref()
                .map(|info| crate::user_mcp_http::info_json(app, username, info))
                .and_then(|entry| entry["status"].as_str().map(str::to_string))
                .unwrap_or_else(|| "unknown".to_string());
            crate::user_mcp_http::publish(app, username, "updated", &proposal.name, &status);
        }
        ProposalAction::Delete => {
            audit_once(app, proposal, username, ip).map_err(|_| ApplyError::Internal)?;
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
