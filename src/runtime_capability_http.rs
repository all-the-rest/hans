//! Owner-only runtime capability registry/selection API. No generic
//! readable-session projection, model body/schema, or credentials.
use crate::db::Session;
use crate::http::{json_response, send_rate_limited, App, HttpError};
use crate::runtime_capability::{CapabilityMetadata, CAPABILITY_VERSION};
use crate::runtime_capability_catalog::authorized_catalog;
use crate::runtime_capability_selection_api::{
    prepare_create, prepare_patch, PreparedSelection, SelectionError,
};
use serde_json::{json, Value};
use std::net::TcpStream;

type HandlerResult = Result<(), HttpError>;
const MUTATIONS_PER_MINUTE: u32 = 30;
#[path = "runtime_capability_registry_http.rs"]
mod registry_impl;

pub(crate) fn matches(path: &str) -> bool {
    path == "/api/capabilities"
        || path.starts_with("/api/capabilities/")
        || path
            .strip_prefix("/api/sessions/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(id, action)| !id.is_empty() && action == "capabilities")
}

fn selection_error(error: SelectionError) -> HttpError {
    match error {
        SelectionError::Bad(message) => HttpError::new(400, message),
        SelectionError::Conflict => {
            HttpError::tagged(409, "session changed concurrently", "SessionConflict")
        }
        SelectionError::Internal => HttpError::new(500, "runtime capability state unavailable"),
    }
}

fn internal(_: String) -> HttpError {
    HttpError::new(500, "runtime capability state unavailable")
}
fn bad(message: impl Into<String>) -> HttpError {
    HttpError::new(400, message)
}
fn provider_supported(app: &App, owner: &str, model: Option<&str>) -> bool {
    if let Some((_, provider)) = app.models.resolve_for_user(model, owner) {
        provider.supports_runtime_capabilities()
    } else {
        model.is_none()
            && app.models.default_id_for_user(owner).is_empty()
            && app.config.provider.kind != "opencode"
    }
}

fn catalog(
    app: &App,
    owner: &str,
    agent: &str,
    cap: Option<&[String]>,
) -> Result<Vec<CapabilityMetadata>, HttpError> {
    let snapshot = app.config_store.current();
    if snapshot.config.active_user(owner).is_none() {
        return Err(HttpError::new(403, "runtime owner unavailable"));
    }
    let permissions = snapshot.config.permissions_for_user(owner);
    authorized_catalog(&app.store, &app.mcp, agent, owner, &permissions, cap).map_err(internal)
}

pub(crate) fn create_selection(
    app: &App,
    owner: &str,
    agent: &str,
    model: Option<&str>,
    cap: Option<&[String]>,
    input: Option<&Value>,
) -> Result<Option<PreparedSelection>, HttpError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !provider_supported(app, owner, model) {
        return Err(bad(
            "runtime capabilities are not supported by this provider",
        ));
    }
    crate::capability_store::require_capability_crypto(app.store.crypto()).map_err(bad)?;
    let catalog = catalog(app, owner, agent, cap)?;
    prepare_create(&app.store, &app.sandbox, owner, &catalog, input)
        .map(Some)
        .map_err(selection_error)
}

pub(crate) struct PatchPlan {
    pub selection: Option<PreparedSelection>,
    pub expected_model: Option<Option<String>>,
    pub require_legacy: bool,
}

pub(crate) fn patch_plan(
    app: &App,
    session: &Session,
    owner: &str,
    requested_model: Option<&str>,
    cap: Option<&[String]>,
    input: Option<&Value>,
) -> Result<PatchPlan, HttpError> {
    if requested_model.is_none() && input.is_none() {
        return Ok(PatchPlan {
            selection: None,
            expected_model: None,
            require_legacy: false,
        });
    }
    let current = app
        .store
        .session_capability_state(&session.id, owner)
        .map_err(internal)?;
    let supported = provider_supported(app, owner, requested_model.or(session.model.as_deref()));
    if !supported && (current.is_some() || input.is_some()) {
        return Err(bad(
            "runtime capabilities are not supported by this provider",
        ));
    }
    let selection = if let Some(input) = input {
        crate::capability_store::require_capability_crypto(app.store.crypto()).map_err(bad)?;
        let catalog = catalog(app, owner, &session.agent, cap)?;
        Some(
            prepare_patch(
                &app.store,
                &app.sandbox,
                owner,
                &catalog,
                current.as_ref(),
                input,
            )
            .map_err(selection_error)?,
        )
    } else {
        None
    };
    Ok(PatchPlan {
        expected_model: (selection.is_some() && requested_model.is_none())
            .then(|| session.model.clone()),
        require_legacy: requested_model.is_some() && !supported,
        selection,
    })
}

pub(crate) fn owner_response(app: &App, session: &Session, revision: Option<i64>) -> Value {
    let mut value = crate::models_http::session_value(app, session);
    if let Some(revision) = revision {
        value["capabilities"] = json!({"version":CAPABILITY_VERSION,"revision":revision});
    }
    value
}

pub(crate) fn prepared_fork(
    app: &App,
    session: &Session,
    owner: &str,
) -> Result<Option<(i64, crate::runtime_capability::SessionSelection)>, HttpError> {
    let Some(state) = app
        .store
        .session_capability_state(&session.id, owner)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    if !provider_supported(app, owner, session.model.as_deref()) {
        return Err(bad(
            "runtime capabilities are not supported by this provider",
        ));
    }
    let catalog = catalog(app, owner, &session.agent, session.mcp_servers.as_deref())?;
    let selection = crate::runtime_capability_selection_api::fork_selection(&state, &catalog);
    crate::runtime_capability_catalog::validate_workspace_root(&app.sandbox, owner, &selection)
        .map_err(bad)?;
    crate::runtime_capability_catalog::active_skills(&app.store, owner, &catalog, &selection)
        .map_err(internal)?;
    Ok(Some((state.revision, selection)))
}

fn session_view(app: &App, session: &Session, owner: &str) -> Result<Value, HttpError> {
    let state = app
        .store
        .session_capability_state(&session.id, owner)
        .map_err(internal)?;
    let encryption = app.store.crypto().enabled();
    let catalog = if encryption {
        catalog(app, owner, &session.agent, session.mcp_servers.as_deref())?
    } else {
        Vec::new()
    };
    let selected = state
        .as_ref()
        .map(|state| crate::runtime_capability_selection_api::fork_selection(state, &catalog));
    let choices:Vec<_>=catalog.iter().map(|item|json!({
        "metadata":item,
        "active":selected.as_ref().is_some_and(|selection|selection.active(&item.id)),
        "advertised":selected.as_ref().is_some_and(|selection|selection.advertised(&item.id)),
    })).collect();
    Ok(json!({
        "version":CAPABILITY_VERSION,
        "supported":encryption&&provider_supported(app,owner,session.model.as_deref()),
        "mode":if state.is_some(){"native"}else{"legacy"},
        "activationIsIntent":true,
        "revision":state.as_ref().map(|state|state.revision),
        "selection":selected,
        "catalog":choices,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_http(
    app: &App,
    stream: &mut TcpStream,
    cookie: Option<&str>,
    path: &str,
    method: &str,
    body: &Value,
    owner: &str,
    ip: Option<&str>,
    public_allowed: bool,
    grants_allowed: bool,
) -> HandlerResult {
    if app
        .config_store
        .current()
        .config
        .active_user(owner)
        .is_none()
    {
        return Err(HttpError::new(403, "runtime owner unavailable"));
    }
    if let Some((id, "capabilities")) = path
        .strip_prefix("/api/sessions/")
        .and_then(|rest| rest.split_once('/'))
    {
        if method != "GET" {
            return Err(HttpError::new(404, "Not found"));
        }
        let id =
            crate::http_path::decode_segment(id).ok_or_else(|| HttpError::new(404, "Not found"))?;
        let session = match crate::session_http::owned_session(
            app,
            &id,
            owner,
            public_allowed,
            grants_allowed,
        ) {
            Ok(session) => session,
            Err(error) => return crate::session_http::send_scope_error(stream, cookie, error),
        };
        return json_response(stream, 200, &session_view(app, &session, owner)?, cookie);
    }
    if method != "GET" {
        if let Err(retry) = app.limiter.check(
            &format!("capability_registry:{owner}"),
            MUTATIONS_PER_MINUTE,
            60_000,
            crate::db::now_ms().max(0) as u64,
        ) {
            return send_rate_limited(stream, retry, cookie);
        }
    }
    let (status, value) = registry_impl::handle_registry(app, path, method, owner, body, ip)?;
    json_response(stream, status, &value, cookie)
}
