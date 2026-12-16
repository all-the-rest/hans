use crate::agent::Agent;
use crate::agents;
use crate::auth::{authenticate, parse_basic, AuthError};
use crate::config::Config;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::http_path::decode_segment;
use crate::ratelimit::RateLimiter;
use crate::sandbox::{Sandbox, UidResolver};
use crate::VERSION;
use serde_json::{json, Value};
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const UI: &str = include_str!("../assets/ui.html");

#[derive(Clone)]
pub struct App {
    pub config: Arc<Config>,
    pub store: Arc<Store>,
    pub sandbox: Arc<Sandbox>,
    pub agent: Arc<Agent>,
    pub limiter: Arc<RateLimiter>,
    pub mcp: Arc<crate::mcp::McpManager>,
    pub automation: Arc<crate::automations::AutomationRuntime>,
    pub events: Arc<crate::events::EventBus>,
    pub attachments: Arc<crate::attachment::AttachmentRegistry>,
    pub browsers: Arc<crate::browser_sandbox::BrowserProfiles>,
    pub browser: Arc<crate::browser::BrowserManager>,
    pub gates: Arc<crate::gates::ConfigGate>,
    pub models: Arc<crate::models::ModelRegistry>,
    pub jobs: Arc<crate::jobs::JobRegistry>,
}

impl App {
    pub fn create(config: Config, warn: &mut dyn FnMut(&str)) -> Result<Self, String> {
        let config = Arc::new(config);
        let crypto = Crypto::from_config(
            config.encryption.key.as_deref(),
            &config.secret,
            config.encryption.required,
        )?;
        if crypto.source() == crate::crypto::Source::Secret {
            warn("hans: encryption.key is not set — deriving the master key from config.secret (set `hans keys generate` output in encryption.key and run `hans keys rotate` to decouple them)");
        }
        let store = Arc::new(Store::open_with_crypto(&config.db, crypto)?);
        let uid_store = store.clone();
        let uid_base = config.sandbox.uid_base;
        let uid_for: UidResolver =
            Arc::new(move |username| uid_store.allocate_uid(username, uid_base));
        let bind_store = store.clone();
        let binding: crate::sandbox::BindingResolver = Arc::new(move |username, uid, dev, ino| {
            bind_store.check_workspace_binding(username, uid, dev, ino)
        });
        let mut sandbox = Sandbox::create(config.sandbox.clone(), Some(uid_for), warn)?;
        sandbox.set_binding_resolver(binding);
        let sandbox = Arc::new(sandbox);
        let limiter = Arc::new(RateLimiter::new());
        let mcp = Arc::new(crate::mcp::McpManager::with_sandbox(
            &config.mcp,
            config.automations.enabled,
            sandbox.clone(),
        ));
        // Per-tool MCP policy (#63): server-global state sealed to the
        // operator (first admin) owner; bootstrap-syncs connected servers.
        mcp.set_tool_policy(
            store.clone(),
            crate::mcp_policy_store::operator_owner(&config),
        );
        let events = Arc::new(crate::events::EventBus::new());
        let attachments = Arc::new(crate::attachment::AttachmentRegistry::from_config(
            events.clone(),
            &config.attachments,
        ));
        let browsers = Arc::new(crate::browser_sandbox::BrowserProfiles::new(
            config.clone(),
            sandbox.clone(),
        ));
        let browser = crate::browser::build_manager(config.clone(), mcp.clone(), browsers.clone());
        let models = Arc::new(crate::models::ModelRegistry::from_config(&config)?);
        // One shared default provider instance: the registry owns it, so
        // key rotation and model resolution act on the same provider.
        let provider = models
            .resolve(None)
            .map(|(_, provider)| provider)
            .unwrap_or_else(|| Arc::new(crate::provider::NoProvider));
        let jobs = Arc::new(crate::jobs::JobRegistry::with_events(events.clone()));
        let mut agent = Agent::new(
            store.clone(),
            sandbox.clone(),
            provider,
            config.agent.clone(),
            config.clone(),
            config.limits.clone(),
            limiter.clone(),
            mcp.clone(),
        );
        agent.set_models(Some(models.clone()));
        agent.set_events(events.clone());
        agent.set_jobs(Some(jobs.clone()));
        agent.set_attachments(attachments.clone());
        agent.browser = Some(browser.clone());
        let gates = Arc::new(crate::gates::ConfigGate::new(
            store.clone(),
            config.tool_gates.clone(),
        ));
        agent.set_gate(gates.clone());
        let agent = Arc::new(agent);
        let automation = Arc::new(crate::automations::AutomationRuntime {
            store: store.clone(),
            sandbox: sandbox.clone(),
            agent: agent.clone(),
            config: config.clone(),
            limiter: limiter.clone(),
            doorbell: Arc::new(crate::automations::Doorbell::new()),
            mcp: mcp.clone(),
            listeners: crate::automation_events::ListenerRegistry::new(),
            models: Some(models.clone()),
            events: events.clone(),
            jobs: Some(jobs.clone()),
        });
        Ok(Self {
            config,
            store,
            sandbox,
            agent,
            limiter,
            mcp,
            automation,
            events,
            attachments,
            browsers,
            browser,
            gates,
            models,
            jobs,
        })
    }

    pub fn sandbox_kind(&self) -> &'static str {
        self.sandbox.kind_str()
    }

    /// Owner-wipe cleanup hook for future user removal: stop/remove every
    /// browser process/profile first, then remove the user's workspace/base
    /// tree. There is no user-removal HTTP surface yet; any future one MUST
    /// call this instead of deleting only rows or only `sandbox.destroy`.
    pub fn wipe_user_data(&self, username: &str) -> Result<(), String> {
        if !crate::config::valid_username(username) {
            return Err("invalid sandbox username".to_string());
        }
        let mut first_error = None;
        if let Err(error) = self
            .browser
            .remove_user(username)
            .and_then(|_| self.browsers.remove_user(username))
        {
            first_error = Some(error);
        }
        if let Err(error) = self.sandbox.destroy(username) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

use crate::http_io::{
    cookie_for, forbidden, origin_allowed, prepare_cors, public_user, read_request,
    response_headers, send_error, share_body,
};
pub(crate) use crate::http_io::{
    cors_headers, json_response, send_rate_limited, HttpError, Request,
};
fn handle_connection(app: &App, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
    let peer = stream.peer_addr().ok().map(|address| address.ip());
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            send_error(&mut stream, error.status, &error.message);
            return;
        }
    };
    prepare_cors(app, &request);
    if let Err(error) = route(app, &request, &mut stream, peer) {
        send_error(&mut stream, error.status, &error.message);
    }
}

fn route(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    peer: Option<IpAddr>,
) -> Result<(), HttpError> {
    let path = if request.path.len() > 1 {
        request.path.trim_end_matches('/')
    } else {
        request.path.as_str()
    };

    // Browser preflight for the optional Rune web client. Answer before auth:
    // an OPTIONS request carries no credentials and must not consume the
    // login rate limit. Origins are only accepted when explicitly configured.
    if request.method == "OPTIONS" {
        if origin_allowed(&app.config, request.header("origin")) {
            let headers = response_headers(204, "text/plain", 0, None);
            let _ = stream.write_all(headers.as_bytes());
        } else {
            send_error(stream, 403, "origin not allowed");
        }
        return Ok(());
    }

    if path == "/api/health" && request.method == "GET" {
        return json_response(
            stream,
            200,
            &json!({
                "ok": true,
                "version": VERSION,
                "sandbox": app.sandbox_kind(),
                "provider": app.config.provider.kind,
            }),
            None,
        );
    }

    let ip_text = peer.map(|address| address.to_string());
    let attempted = request
        .header("authorization")
        .and_then(parse_basic)
        .map(|(username, _)| username);
    let auth = match authenticate(&request.headers, &app.config, peer, &app.limiter, now_ms()) {
        Ok(auth) => auth,
        Err(AuthError::RateLimited { retry_after_ms }) => {
            // One audit row per address per minute; otherwise an attacker can
            // grow the audit table with rejected requests.
            let key = format!(
                "audit-rate-limited:{}",
                ip_text.as_deref().unwrap_or("unknown")
            );
            if app
                .limiter
                .check(&key, 1, 60_000, now_ms().max(0) as u64)
                .is_ok()
            {
                app.store.audit_best_effort(
                    attempted.as_deref().unwrap_or("-"),
                    "login",
                    "rate-limited",
                    ip_text.as_deref(),
                );
            }
            return send_rate_limited(stream, retry_after_ms, None);
        }
        Err(AuthError::Unauthorized) => {
            app.store.audit_best_effort(
                attempted.as_deref().unwrap_or("-"),
                "login",
                "failed",
                ip_text.as_deref(),
            );
            return json_response(
                stream,
                401,
                &json!({"_tag": "UnauthorizedError", "message": "Authentication required"}),
                None,
            );
        }
    };
    let username = auth.username.clone();
    match auth.via {
        // Password logins are one-shot: the browser then uses the cookie.
        "password" => app
            .store
            .audit_best_effort(&username, "login", auth.via, ip_text.as_deref()),
        // SSO re-authenticates on every request, so log successful forwarded
        // logins at most once per user per five minutes instead of one row per
        // API call. Rejected identities are audited in the error paths above.
        "sso" => {
            let now = now_ms().max(0) as u64;
            if app
                .limiter
                .check(&format!("audit-sso:{username}"), 1, 300_000, now)
                .is_ok()
            {
                app.store
                    .audit_best_effort(&username, "login", auth.via, ip_text.as_deref());
            }
        }
        _ => {}
    }
    let cookie = cookie_for(&auth, request);
    // Both switches come from Config, never from the database: toggling the
    // feature off makes stored grants/public flags inert on the next restart.
    let public_allowed = app.config.sharing.enabled && app.config.sharing.allow_public;
    let grants_allowed = app.config.sharing.enabled;

    if path == "/" && request.method == "GET" {
        let mut headers =
            response_headers(200, "text/html; charset=utf-8", UI.len(), cookie.as_deref());
        headers = headers.replace(
            "cache-control: no-store\r\n",
            "cache-control: no-store\r\ncontent-security-policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src https:; frame-ancestors 'none'\r\n",
        );
        return stream
            .write_all(headers.as_bytes())
            .and_then(|_| stream.write_all(UI.as_bytes()))
            .map_err(|e| HttpError::new(500, e.to_string()));
    }

    match path {
        "/api/me" if request.method == "GET" => {
            let mut body = public_user(&app.config, &username);
            body["permissions"] = json!(app.config.permissions_for_user(&username));
            body["sandbox"] = json!(app.sandbox_kind());
            body["sandboxNetwork"] = json!(app.config.sandbox.allow_network);
            body["provider"] = json!(app.config.provider.kind);
            body["providers"] = json!(crate::provider_status::status_json(
                &app.models,
                Some(&username),
                false
            ));
            body["version"] = json!(VERSION);
            body["auth"] = json!(auth.via);
            body["sharing"] = json!({
                "enabled": grants_allowed,
                "allowPublic": public_allowed,
                "targets": app.config.sharing.allowed_users
                    .iter()
                    .filter(|name| name.as_str() != username)
                    .collect::<Vec<_>>(),
            });
            json_response(stream, 200, &body, cookie.as_deref())
        }
        "/api/audit" if request.method == "GET" => {
            let is_admin = app
                .config
                .user(&username)
                .map(|user| user.role == "admin")
                .unwrap_or(false);
            if !is_admin {
                return json_response(
                    stream,
                    403,
                    &json!({"_tag": "ForbiddenError", "message": "admin role required"}),
                    cookie.as_deref(),
                );
            }
            let limit = request
                .query_param("limit")
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(100);
            let entries = app
                .store
                .list_audit(limit)
                .map_err(|e| HttpError::new(500, e))?;
            json_response(stream, 200, &json!({"data": entries}), cookie.as_deref())
        }
        "/api/agents" if request.method == "GET" => json_response(
            stream,
            200,
            &json!({
                "data": agents::AGENTS,
                "default": agents::default_agent().id,
            }),
            cookie.as_deref(),
        ),
        "/api/sessions" if request.method == "GET" => crate::session_http::list_sessions(
            app,
            stream,
            cookie.as_deref(),
            &username,
            public_allowed,
            grants_allowed,
            request.query_param("search").and_then(decode_segment),
            request.query_param("parentID").and_then(decode_segment),
            request.query_param("archived").map(str::to_string),
        ),
        "/api/sessions" if request.method == "POST" => {
            let body = request.json()?;
            crate::session_http::create_session(
                app,
                stream,
                cookie.as_deref(),
                &username,
                ip_text.as_deref(),
                &body,
            )
        }
        "/api/events" => {
            if request.method != "GET" {
                json_response(
                    stream,
                    405,
                    &json!({"_tag": "MethodNotAllowed"}),
                    cookie.as_deref(),
                )
            } else {
                let since = request
                    .query_param("since")
                    .and_then(|value| value.parse::<u64>().ok())
                    .or_else(|| {
                        request
                            .header("last-event-id")
                            .and_then(|value| value.parse::<u64>().ok())
                    });
                crate::events_http::handle(app, stream, &username, since, cookie.as_deref())
            }
        }
        "/api/models" => crate::automation_http::respond_http(
            stream,
            cookie.as_deref(),
            crate::models_http::handle(app, &request.method, &username),
        ),
        _ if path == "/api/jobs" => crate::automation_http::respond_http(
            stream,
            cookie.as_deref(),
            crate::jobs_http::handle(app, &request.method, &request.query, &username),
        ),
        _ if path == "/api/worktrees" => {
            let payload = request.json()?;
            crate::automation_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::workspaces_http::handle(
                    app,
                    path,
                    &request.method,
                    &request.query,
                    &payload,
                    &username,
                ),
            )
        }
        _ if path == "/api/search" => {
            let payload = request.json()?;
            crate::automation_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::search_http::handle(app, &request.method, &payload, &username),
            )
        }
        _ if path == "/api/mcp/servers" || path.starts_with("/api/mcp/servers/") => {
            // #62 admin routes (create/test/reconnect/delete) are stream-based
            // so creation can answer 429 with Retry-After; everything else
            // (inventory, toggles, events discovery) stays in mcp_http.
            if let Some(result) = crate::mcp_admin::try_handle(
                app,
                request,
                stream,
                &username,
                cookie.as_deref(),
                ip_text.as_deref(),
            ) {
                result
            } else if let Some(result) = crate::mcp_policy_http::try_handle(
                app,
                request,
                stream,
                &username,
                cookie.as_deref(),
                ip_text.as_deref(),
            ) {
                result
            } else {
                crate::automation_http::respond_http(
                    stream,
                    cookie.as_deref(),
                    crate::mcp_http::handle(
                        app,
                        path,
                        &request.method,
                        &username,
                        ip_text.as_deref(),
                    ),
                )
            }
        }
        _ if path.starts_with("/api/functions") => {
            let payload = request.json()?;
            crate::function_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::function_http::handle(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                ),
            )
        }
        _ if path.starts_with("/api/storage") => {
            let (status, body) = crate::storage_http::handle(
                app,
                path,
                &request.method,
                &username,
                ip_text.as_deref(),
            );
            json_response(stream, status, &body, cookie.as_deref())
        }
        _ if path.starts_with("/api/automations") => {
            let payload = request.json()?;
            crate::automation_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::automation_http::handle(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                    &request.query,
                ),
            )
        }
        _ if path.starts_with("/api/agents/") => {
            let _ = ip_text;
            let payload = request.json()?;
            crate::policy_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::policy_http::handle_instructions(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                ),
            )
        }
        _ if path == "/api/rules" || path.starts_with("/api/rules/") => {
            let payload = request.json()?;
            crate::policy_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::policy_http::handle_rules(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                ),
            )
        }
        _ if path.starts_with("/api/sessions/") => {
            let rest = &path["/api/sessions/".len()..];
            let (id_text, action) = match rest.split_once('/') {
                Some((id, action)) => (id, Some(action)),
                None => (rest, None),
            };
            let Some(session_id) = decode_segment(id_text) else {
                return Err(HttpError::new(404, "Not found"));
            };
            if session_id.is_empty() {
                return Err(HttpError::new(404, "Not found"));
            }
            match (action, request.method.as_str()) {
                (None, "GET") => crate::session_http::get_session(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    public_allowed,
                    grants_allowed,
                ),
                (Some("children"), "GET") => {
                    let Some(_session) = app
                        .store
                        .get_readable_session(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let children = app
                        .store
                        .readable_child_sessions(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?;
                    let data: Vec<Value> = children
                        .iter()
                        .map(|s| crate::models_http::session_value(app, s))
                        .collect();
                    json_response(stream, 200, &json!({"data": data}), cookie.as_deref())
                }
                (Some("shares"), "GET") => {
                    if !grants_allowed {
                        return forbidden(stream, cookie.as_deref());
                    }
                    let Some(session) = app
                        .store
                        .get_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    json_response(
                        stream,
                        200,
                        &share_body(&app.store, &session.id, &username)?,
                        cookie.as_deref(),
                    )
                }
                (Some("shares"), "POST") => {
                    if !grants_allowed {
                        return forbidden(stream, cookie.as_deref());
                    }
                    let Some(session) = app
                        .store
                        .get_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let body = request.json()?;
                    let Some(target) = body.get("username").and_then(Value::as_str) else {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "username is required"}),
                            cookie.as_deref(),
                        );
                    };
                    // The single config gate also covers unknown users, self
                    // targets and disabled sharing.
                    if !app.config.can_share_with(&username, target) {
                        return forbidden(stream, cookie.as_deref());
                    }
                    app.store
                        .grant_share(&session.id, &username, target)
                        .map_err(|e| HttpError::new(500, e))?;
                    app.store.audit_best_effort(
                        &username,
                        "share.grant",
                        &format!("{}:{}", session.id, target),
                        ip_text.as_deref(),
                    );
                    json_response(
                        stream,
                        200,
                        &share_body(&app.store, &session.id, &username)?,
                        cookie.as_deref(),
                    )
                }
                (Some("shares/public"), "PATCH") => {
                    if !public_allowed {
                        return forbidden(stream, cookie.as_deref());
                    }
                    let Some(session) = app
                        .store
                        .get_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let body = request.json()?;
                    let Some(public) = body.get("public").and_then(Value::as_bool) else {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "public must be a boolean"}),
                            cookie.as_deref(),
                        );
                    };
                    app.store
                        .set_shared_public(&session.id, &username, public)
                        .map_err(|e| HttpError::new(500, e))?;
                    app.store.audit_best_effort(
                        &username,
                        if public {
                            "share.public_on"
                        } else {
                            "share.public_off"
                        },
                        &session.id,
                        ip_text.as_deref(),
                    );
                    json_response(
                        stream,
                        200,
                        &share_body(&app.store, &session.id, &username)?,
                        cookie.as_deref(),
                    )
                }
                (Some(action), "DELETE") if action.starts_with("shares/") => {
                    if !grants_allowed {
                        return forbidden(stream, cookie.as_deref());
                    }
                    let Some(session) = app
                        .store
                        .get_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let Some(target) =
                        decode_segment(&action["shares/".len()..]).filter(|name| !name.is_empty())
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    if !app
                        .store
                        .revoke_share(&session.id, &username, &target)
                        .map_err(|e| HttpError::new(500, e))?
                    {
                        return Err(HttpError::new(404, "Not found"));
                    }
                    app.store.audit_best_effort(
                        &username,
                        "share.revoke",
                        &format!("{}:{}", session.id, target),
                        ip_text.as_deref(),
                    );
                    stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .map_err(|e| HttpError::new(500, e.to_string()))
                }
                (Some("interrupt"), "POST") => {
                    let Some(session) = app
                        .store
                        .get_readable_session(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    if session.username != username {
                        return forbidden(stream, cookie.as_deref());
                    }
                    let interrupted = app.agent.interrupt(&session_id);
                    app.store.audit_best_effort(
                        &username,
                        "session.interrupt",
                        &session_id,
                        ip_text.as_deref(),
                    );
                    json_response(
                        stream,
                        200,
                        &json!({"interrupted": interrupted}),
                        cookie.as_deref(),
                    )
                }
                (Some("pause"), "POST") => {
                    let body = request.json()?;
                    crate::pause_http::handle_pause(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                        &body,
                        true,
                    )
                }
                (Some("resume"), "POST") => {
                    let body = request.json()?;
                    crate::pause_http::handle_pause(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                        &body,
                        false,
                    )
                }
                (Some("context"), "GET") => crate::compact_http::handle_context(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    public_allowed,
                    grants_allowed,
                ),
                (Some("compact"), "POST") => {
                    let body = request.json()?;
                    crate::compact_http::handle_compact(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                        &body,
                    )
                }
                (Some("fork"), "POST") => {
                    let body = request.json()?;
                    crate::session_http::fork_session(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                        &body,
                    )
                }
                (Some("inbox"), "GET") => crate::queue_http::list_inbox(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    public_allowed,
                    grants_allowed,
                ),
                (Some(action), "DELETE") if action.starts_with("inbox/") => {
                    let entry = &action["inbox/".len()..];
                    let Some(entry_id) = decode_segment(entry).filter(|value| !value.is_empty())
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    crate::queue_http::cancel_inbox(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &entry_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                    )
                }
                (None, "PATCH") => {
                    let body = request.json()?;
                    crate::session_http::patch_session(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                        &body,
                    )
                }
                (None, "DELETE") => {
                    let Some(session) = app
                        .store
                        .get_readable_session(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    if session.username != username {
                        return forbidden(stream, cookie.as_deref());
                    }
                    // Hold the exclusive browser lifecycle guard while
                    // resolving, cleaning and deleting the tree: profiles are
                    // credential-equivalent, so cleanup failure must fail
                    // before any DB delete (retryable), and a concurrent
                    // profile start or new descendant cannot leave an orphan.
                    // Compare-and-delete reruns if the tree changed meanwhile.
                    app.browsers.with_exclusive_lifecycle(
                        || -> Result<Vec<String>, HttpError> {
                            for _ in 0..8 {
                                let tree_ids = app
                                    .store
                                    .session_tree_ids(&session_id, &username)
                                    .map_err(|e| HttpError::new(500, e))?;
                                for tree_id in &tree_ids {
                                    app.browser.forget_session(&username, tree_id);
                                    app.browsers
                                        .remove_session_exclusive(&username, tree_id)
                                        .map_err(|error| {
                                            HttpError::new(
                                                500,
                                                format!("browser profile cleanup failed: {error}"),
                                            )
                                        })?;
                                }
                                if let Some(deleted_ids) = app
                                    .store
                                    .delete_session_tree_if_unchanged(
                                        &session_id,
                                        &username,
                                        &tree_ids,
                                    )
                                    .map_err(|e| HttpError::new(500, e))?
                                {
                                    return Ok(deleted_ids);
                                }
                            }
                            Err(HttpError::new(
                                500,
                                "session tree changed during delete".to_string(),
                            ))
                        },
                    )?;
                    app.store.audit_best_effort(
                        &username,
                        "session.delete",
                        &session_id,
                        ip_text.as_deref(),
                    );
                    app.events.publish(
                        &username,
                        "session.deleted",
                        json!({"sessionId": session_id}),
                    );
                    stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .map_err(|e| HttpError::new(500, e.to_string()))
                }
                (Some("messages"), "POST") => {
                    let Some(session) = app
                        .store
                        .get_readable_session(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    if session.username != username {
                        return forbidden(stream, cookie.as_deref());
                    }
                    if session.paused {
                        return crate::pause_http::paused_conflict(stream, cookie.as_deref());
                    }
                    let body = request.json()?;
                    let Some(content) = body.get("content").and_then(Value::as_str) else {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "content is required"}),
                            cookie.as_deref(),
                        );
                    };
                    if content.trim().is_empty() {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "content is required"}),
                            cookie.as_deref(),
                        );
                    }
                    // Per-turn override only: validated here, never stored
                    // on the session (the agent resolves it for this turn).
                    let model_override = match crate::models_http::requested_model(&body) {
                        Ok(value) => value,
                        Err(message) => {
                            return crate::models_http::unknown_model(
                                stream,
                                app,
                                cookie.as_deref(),
                                message,
                                &username,
                            );
                        }
                    };
                    if let Some(id) = &model_override {
                        if !app.models.contains_for_user(id, &username) {
                            return crate::models_http::unknown_model(
                                stream,
                                app,
                                cookie.as_deref(),
                                format!("unknown model: {id}"),
                                &username,
                            );
                        }
                    }
                    // Dedicated explicit-action marker (#64): strict shape,
                    // scoped to this single turn, never derived from text.
                    let explicit_actions: Vec<String> = match body.get("explicitActions") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(Value::Array(items)) => {
                            let mut markers = Vec::with_capacity(items.len());
                            let mut valid = items.len() <= 20;
                            for item in items {
                                match item.as_str() {
                                    Some(text)
                                        if !text.is_empty()
                                            && text.chars().count() <= 128
                                            && !text.chars().any(char::is_whitespace) =>
                                    {
                                        markers.push(text.to_string());
                                    }
                                    _ => valid = false,
                                }
                            }
                            if !valid {
                                return json_response(
                                    stream,
                                    400,
                                    &json!({"_tag": "BadRequest", "message": "explicitActions must be an array of at most 20 non-empty strings without whitespace"}),
                                    cookie.as_deref(),
                                );
                            }
                            markers
                        }
                        Some(_) => {
                            return json_response(
                                stream,
                                400,
                                &json!({"_tag": "BadRequest", "message": "explicitActions must be an array of strings"}),
                                cookie.as_deref(),
                            );
                        }
                    };
                    if let Err(retry_after_ms) = app.limiter.check(
                        &format!("messages:{username}"),
                        app.config.limits.messages_per_minute,
                        60_000,
                        now_ms().max(0) as u64,
                    ) {
                        app.store.audit_best_effort(
                            &username,
                            "message",
                            "rate-limited",
                            ip_text.as_deref(),
                        );
                        return send_rate_limited(stream, retry_after_ms, cookie.as_deref());
                    }
                    let queue_requested = match crate::queue_http::queue_requested(&body) {
                        Ok(value) => value,
                        Err(message) => {
                            return json_response(
                                stream,
                                400,
                                &json!({"_tag": "BadRequest", "message": message}),
                                cookie.as_deref(),
                            );
                        }
                    };
                    // Fresh re-check: a pause that landed after the session
                    // fetch above must still fail closed (no queue, no turn).
                    if app
                        .store
                        .session_is_paused(&session_id)
                        .map_err(|e| HttpError::new(500, e))?
                    {
                        return crate::pause_http::paused_conflict(stream, cookie.as_deref());
                    }
                    if queue_requested && app.agent.is_busy(&session_id) {
                        return crate::queue_http::enqueue_for_busy(
                            app,
                            stream,
                            cookie.as_deref(),
                            &session_id,
                            &username,
                            ip_text.as_deref(),
                            content,
                            model_override.as_deref(),
                        );
                    }
                    let Some(lock) = app.agent.reserve(&session_id) else {
                        return Err(HttpError::new(409, "session is already running"));
                    };
                    let cancel = app.agent.begin_turn(&session_id);
                    if !explicit_actions.is_empty() {
                        app.agent.set_turn_explicit(&session_id, explicit_actions);
                    }
                    app.store.audit_best_effort(
                        &username,
                        "message",
                        &session_id,
                        ip_text.as_deref(),
                    );
                    crate::turn_stream::stream_messages(
                        app,
                        stream,
                        &session,
                        &username,
                        content,
                        model_override,
                        lock,
                        cancel,
                        cookie.as_deref(),
                    )
                }
                (Some("command"), "POST") => {
                    let Some(session) = app
                        .store
                        .get_readable_session(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                        )
                        .map_err(|e| HttpError::new(500, e))?
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    if session.username != username {
                        return forbidden(stream, cookie.as_deref());
                    }
                    if session.paused {
                        return crate::pause_http::paused_conflict(stream, cookie.as_deref());
                    }
                    let body = request.json()?;
                    let Some(raw_name) = body.get("command").and_then(Value::as_str) else {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "command is required"}),
                            cookie.as_deref(),
                        );
                    };
                    let name = raw_name.trim().trim_start_matches('/');
                    if name.is_empty() || name.contains(char::is_whitespace) {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "invalid command name"}),
                            cookie.as_deref(),
                        );
                    }
                    let arguments = match body.get("arguments") {
                        None | Some(Value::Null) => "",
                        Some(Value::String(text)) => text.as_str(),
                        Some(_) => {
                            return json_response(
                                stream,
                                400,
                                &json!({"_tag": "BadRequest", "message": "arguments must be a string"}),
                                cookie.as_deref(),
                            );
                        }
                    };
                    if crate::commands::find(name).is_none() {
                        let known = crate::commands::COMMANDS
                            .iter()
                            .map(|spec| format!("/{}", spec.name))
                            .collect::<Vec<_>>()
                            .join(", ");
                        return json_response(
                            stream,
                            400,
                            &json!({
                                "_tag": "BadRequest",
                                "message": format!("unknown command: /{name} (known: {known})"),
                            }),
                            cookie.as_deref(),
                        );
                    }
                    if let Err(retry_after_ms) = app.limiter.check(
                        &format!("messages:{username}"),
                        app.config.limits.messages_per_minute,
                        60_000,
                        now_ms().max(0) as u64,
                    ) {
                        app.store.audit_best_effort(
                            &username,
                            "command",
                            "rate-limited",
                            ip_text.as_deref(),
                        );
                        return send_rate_limited(stream, retry_after_ms, cookie.as_deref());
                    }
                    if app
                        .store
                        .session_is_paused(&session_id)
                        .map_err(|e| HttpError::new(500, e))?
                    {
                        return crate::pause_http::paused_conflict(stream, cookie.as_deref());
                    }
                    app.store.audit_best_effort(
                        &username,
                        "command",
                        &session.id,
                        ip_text.as_deref(),
                    );
                    crate::turn_stream::stream_command(
                        app,
                        stream,
                        &session,
                        &username,
                        name,
                        arguments,
                        cookie.as_deref(),
                    )
                }
                (Some("handoffs"), "GET") => crate::policy_http::respond_http(
                    stream,
                    cookie.as_deref(),
                    crate::policy_http::handle_handoffs(
                        app,
                        &session_id,
                        None,
                        &request.method,
                        &json!({}),
                        &username,
                        ip_text.as_deref(),
                    ),
                ),
                (Some(action), "PATCH") if action.starts_with("handoffs/") => {
                    let sub = &action["handoffs/".len()..];
                    let body = request.json()?;
                    crate::policy_http::respond_http(
                        stream,
                        cookie.as_deref(),
                        crate::policy_http::handle_handoffs(
                            app,
                            &session_id,
                            Some(sub),
                            &request.method,
                            &body,
                            &username,
                            ip_text.as_deref(),
                        ),
                    )
                }
                (Some("permissions"), "GET") => crate::gate_http::list_permissions(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    ip_text.as_deref(),
                    public_allowed,
                    grants_allowed,
                ),
                (Some(action), "POST")
                    if action.starts_with("permissions/") && action.ends_with("/reply") =>
                {
                    let request_id = &action["permissions/".len()..action.len() - "/reply".len()];
                    let Some(request_id) = decode_segment(request_id).filter(|id| !id.is_empty())
                    else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let body = request.json()?;
                    crate::gate_http::reply_permission(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &request_id,
                        &body,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                    )
                }
                (Some(action), "POST")
                    if action.starts_with("forms/") && action.ends_with("/reply") =>
                {
                    let form_id = &action["forms/".len()..action.len() - "/reply".len()];
                    let Some(form_id) = decode_segment(form_id).filter(|id| !id.is_empty()) else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    let body = request.json()?;
                    crate::gate_http::reply_form(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &form_id,
                        &body,
                        &username,
                        ip_text.as_deref(),
                        public_allowed,
                        grants_allowed,
                    )
                }
                (Some(action), _)
                    if action == "attachments" || action.starts_with("attachments/") =>
                {
                    crate::attachment_http::handle(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        ip_text.as_deref(),
                        action,
                        request,
                        public_allowed,
                        grants_allowed,
                    )
                }
                (Some(_), _) | (None, _) => json_response(
                    stream,
                    405,
                    &json!({"_tag": "MethodNotAllowed"}),
                    cookie.as_deref(),
                ),
            }
        }
        _ if path.starts_with("/api/admin/providers") => crate::admin_providers::handle_request(
            app,
            request,
            stream,
            &username,
            cookie.as_deref(),
            ip_text.as_deref(),
        ),
        _ => Err(HttpError::new(404, "Not found")),
    }
}

pub fn bind(host: &str, port: u16) -> Result<(TcpListener, u16), String> {
    let listener =
        TcpListener::bind((host, port)).map_err(|e| format!("cannot bind {host}:{port}: {e}"))?;
    let port = listener
        .local_addr()
        .map(|address| address.port())
        .unwrap_or(port);
    Ok((listener, port))
}

/// Serve until `shutdown` is set. Each connection gets its own thread; the
/// shared store, sandbox and agent are behind `Arc`.
pub fn serve_listener(app: App, listener: TcpListener, shutdown: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    // Attachments expire lazily on every operation; this lightweight reaper
    // also emits `attachment.detached` promptly when no request arrives.
    let reaper_app = app.clone();
    let reaper_shutdown = shutdown.clone();
    std::thread::spawn(move || {
        while !reaper_shutdown.load(Ordering::Relaxed) {
            reaper_app.attachments.reap_idle();
            reaper_app.browser.reap_idle(now_ms().max(0) as u64);
            reaper_app.browsers.reap_idle(now_ms().max(0) as u64);
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let active = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::Relaxed) >= 512 {
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let app = app.clone();
                let active = active.clone();
                std::thread::spawn(move || {
                    handle_connection(&app, stream);
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                eprintln!("hans: accept failed: {error}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    app.browser.stop_all();
    app.browsers.stop_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_io::find_bytes;

    #[test]
    fn percent_decoding_is_strict() {
        assert_eq!(decode_segment("ses_abc").as_deref(), Some("ses_abc"));
        assert_eq!(decode_segment("a%20b").as_deref(), Some("a b"));
        assert!(decode_segment("a%zz").is_none());
        assert!(decode_segment("%FF").is_none());
    }

    #[test]
    fn header_terminator_is_found() {
        assert_eq!(find_bytes(b"a\r\n\r\nb", b"\r\n\r\n"), Some(1));
        assert_eq!(find_bytes(b"abc", b"\r\n\r\n"), None);
    }
}
