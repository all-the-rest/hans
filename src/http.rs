use crate::agents;
pub use crate::app::App;
use crate::auth::{authenticate_with, parse_basic, AuthError};
use crate::db::now_ms;
use crate::http_path::decode_segment;
use crate::VERSION;
#[cfg(test)]
#[path = "http_tests.rs"]
mod http_tests;
// Post-commit browser cleanup of a deleted session tree lives in its own file
// to keep this router under the ratchet ceiling.
#[path = "session_http_cleanup.rs"]
pub(crate) mod session_cleanup;
use serde_json::{json, Value};
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const UI: &str = include_str!("../assets/ui.html");

use crate::http_io::{
    audit_rate_limited, cookie_for, forbidden, origin_allowed, prepare_cors, public_user,
    read_request, response_headers, send_error, share_body,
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
            send_error(&mut stream, error.status, &error.message, error.tag);
            return;
        }
    };
    prepare_cors(app, &request);
    if let Err(error) = route(app, &request, &mut stream, peer) {
        send_error(&mut stream, error.status, &error.message, error.tag);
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
            send_error(stream, 403, "origin not allowed", None);
        }
        return Ok(());
    }

    if path == "/api/health" && request.method == "GET" {
        return crate::http_io::health_response(app, stream);
    }

    let ip_text = peer.map(|address| address.to_string());
    let attempted = request
        .header("authorization")
        .and_then(parse_basic)
        .map(|(username, _)| username);
    let auto_create =
        |name: &str| crate::users_admin::provision_sso_user(app, name, ip_text.as_deref()).is_ok();
    let auth = match authenticate_with(
        &request.headers,
        &app.config,
        peer,
        &app.limiter,
        now_ms(),
        Some(&auto_create),
    ) {
        Ok(auth) => auth,
        Err(AuthError::RateLimited { retry_after_ms }) => {
            // One audit row per address per minute (the key is the address
            // alone, so only the first attempted username is audited; see
            // `audit_rate_limited`); otherwise an attacker can grow the
            // audit table with rejected requests.
            audit_rate_limited(
                app,
                ip_text.as_deref().unwrap_or("unknown"),
                attempted.as_deref().unwrap_or("-"),
                "login",
                ip_text.as_deref(),
            );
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
                // The sharing vector itself is restart-only, but a deleted
                // target must disappear from the live view immediately.
                "targets": app.config.sharing.allowed_users
                    .iter()
                    .filter(|name| {
                        name.as_str() != username
                            && app.config.active_user(name.as_str()).is_some()
                    })
                    .collect::<Vec<_>>(),
            });
            json_response(stream, 200, &body, cookie.as_deref())
        }
        "/api/audit" if request.method == "GET" => {
            let is_admin = app
                .config
                .active_user(&username)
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
        _ if crate::runtime_capability_http::matches(path) => {
            crate::runtime_capability_http::handle_http(
                app,
                stream,
                cookie.as_deref(),
                path,
                &request.method,
                &request.capability_json(&app.config)?,
                &username,
                ip_text.as_deref(),
                public_allowed,
                grants_allowed,
            )
        }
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
            let body = request.session_capability_json(&app.config)?;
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
        _ if path == "/api/mcp/config-proposals"
            || path.starts_with("/api/mcp/config-proposals/") =>
        {
            // #93 agent-proposed configuration changes: the confirmation
            // surface. Method checks run before body parsing; `429` goes
            // through `send_rate_limited` for the Retry-After header.
            if let Some(reply) = crate::mcp_proposal_http::precheck_method(path, &request.method) {
                json_response(stream, reply.status, &reply.body, cookie.as_deref())
            } else {
                let payload = request.json()?;
                let reply = crate::mcp_proposal_http::handle(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                );
                match reply.retry_after_ms {
                    Some(retry_after_ms) => {
                        send_rate_limited(stream, retry_after_ms, cookie.as_deref())
                    }
                    None => json_response(stream, reply.status, &reply.body, cookie.as_deref()),
                }
            }
        }
        _ if path == "/api/mcp/user-servers" || path.starts_with("/api/mcp/user-servers/") => {
            // #103 owner-scoped user servers: every authenticated user, never
            // admin-only. The kill switch and the method check run BEFORE
            // body parsing, so the fixed 403 / 405 win over malformed JSON;
            // an over-cap Content-Length is still rejected by `read_request`
            // with 413 before routing. `handle` repeats both checks for
            // direct callers.
            if !app.mcp.user_servers_enabled() {
                json_response(
                    stream,
                    403,
                    &crate::user_mcp_http::kill_switch_body(),
                    cookie.as_deref(),
                )
            } else if let Some(reply) = crate::user_mcp_http::precheck_method(path, &request.method)
            {
                json_response(stream, reply.status, &reply.body, cookie.as_deref())
            } else {
                // `429` goes through `send_rate_limited` for the Retry-After
                // header; everything else is a plain JSON reply.
                let payload = request.json()?;
                let reply = crate::user_mcp_http::handle(
                    app,
                    path,
                    &request.method,
                    &payload,
                    &username,
                    ip_text.as_deref(),
                );
                match reply.retry_after_ms {
                    Some(retry_after_ms) => {
                        send_rate_limited(stream, retry_after_ms, cookie.as_deref())
                    }
                    None => json_response(stream, reply.status, &reply.body, cookie.as_deref()),
                }
            }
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
        "/api/notifications/read" => {
            let payload = if request.method == "POST" {
                request.json()?
            } else {
                json!({})
            };
            let response = crate::automation_http::handle_notification_read(
                &app.events,
                &request.method,
                &payload,
                &username,
            );
            json_response(stream, response.status, &response.body, cookie.as_deref())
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
                (Some("messages"), "GET") => {
                    let body = crate::transcript_http::page_body(
                        &app.store,
                        &session_id,
                        &username,
                        public_allowed,
                        grants_allowed,
                        &request.query,
                    )?;
                    crate::http_io::json_bytes(stream, &body, cookie.as_deref())
                }
                (None | Some("metadata"), "GET") => crate::session_http::get_session(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    public_allowed,
                    grants_allowed,
                    action.is_none(),
                ),
                (Some(action), "GET") if action.starts_with("plugins/") => {
                    let Some(name) = decode_segment(&action["plugins/".len()..]).filter(|name| {
                        !name.is_empty()
                            && name.chars().all(|ch| {
                                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
                            })
                    }) else {
                        return Err(HttpError::new(404, "Not found"));
                    };
                    crate::plugin_http::get_plugin(
                        app,
                        stream,
                        cookie.as_deref(),
                        &session_id,
                        &username,
                        &name,
                    )
                }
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
                (Some(action @ "auto-compaction"), "GET" | "PATCH")
                | (Some(action @ "context"), "GET")
                | (Some(action @ "compact"), "POST") => crate::compact_http::handle_action(
                    app,
                    stream,
                    cookie.as_deref(),
                    &session_id,
                    &username,
                    ip_text.as_deref(),
                    public_allowed,
                    grants_allowed,
                    action,
                    request,
                ),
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
                    let body = request.session_capability_json(&app.config)?;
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
                    // Browser profile data is per user and persistent (#105):
                    // deleting a session only drops its in-memory contexts.
                    // Compare-and-delete reruns if the tree changed meanwhile.
                    let deleted_ids = {
                        let mut deleted = None;
                        for _ in 0..8 {
                            let tree_ids = app
                                .store
                                .session_tree_ids(&session_id, &username)
                                .map_err(|e| HttpError::new(500, e))?;
                            for tree_id in &tree_ids {
                                app.browser.forget_session(&username, tree_id);
                            }
                            if let Some(deleted_ids) = app
                                .store
                                .delete_session_tree_if_unchanged(&session_id, &username, &tree_ids)
                                .map_err(|e| HttpError::new(500, e))?
                            {
                                deleted = Some(deleted_ids);
                                break;
                            }
                        }
                        deleted.ok_or_else(|| {
                            HttpError::new(500, "session tree changed during delete".to_string())
                        })?
                    };
                    // The DB tree is gone: drop the deleted ids' in-memory
                    // browser state, but not a recreated id's fresh state.
                    let artifacts_failed = session_cleanup::cleanup_deleted_browser_state(
                        app,
                        &username,
                        &deleted_ids,
                    );
                    // The tree delete committed, so the audit row and event
                    // describe something that happened even if the browser
                    // cleanup failed. The client gets a 500 for the cleanup,
                    // not for the delete.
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
                    if artifacts_failed {
                        return Err(HttpError::new(
                            500,
                            "browser data cleanup failed".to_string(),
                        ));
                    }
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
                        audit_rate_limited(
                            app,
                            &format!("message:{username}"),
                            &username,
                            "message",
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
                        return Err(HttpError::tagged(
                            409,
                            "session is already running",
                            "SessionBusy",
                        ));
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
                    if crate::commands::find(name).is_none() && app.plugins.command(name).is_none()
                    {
                        let mut known = crate::commands::COMMANDS
                            .iter()
                            .map(|spec| format!("/{}", spec.name))
                            .collect::<Vec<_>>();
                        known.extend(
                            app.plugins
                                .commands()
                                .iter()
                                .map(|spec| format!("/{}", spec.name)),
                        );
                        let known = known.join(", ");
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
                        audit_rate_limited(
                            app,
                            &format!("command:{username}"),
                            &username,
                            "command",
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
                (Some(action), _) if action == "browser" || action.starts_with("browser/") => {
                    crate::browser_http::handle(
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
        "/api/admin/config/reload" => crate::config_http::handle_reload(
            app,
            stream,
            &request.method,
            &username,
            cookie.as_deref(),
            ip_text.as_deref(),
        ),
        _ if path == "/api/admin/users" || path.starts_with("/api/admin/users/") => {
            crate::users_http::handle_request(
                app,
                request,
                stream,
                &username,
                cookie.as_deref(),
                ip_text.as_deref(),
            )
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
    let reaper = std::thread::spawn(move || {
        let mut frames = crate::browser::frames::FrameWorkers::new(
            reaper_app.browser_frames.clone(),
            reaper_shutdown.clone(),
        );
        while !reaper_shutdown.load(Ordering::Relaxed) {
            reaper_app.attachments.reap_idle();
            reaper_app.browser.reap_idle(now_ms().max(0) as u64);
            reaper_app.browsers.reap_idle(now_ms().max(0) as u64);
            reaper_app.browser_artifacts.reap_expired();
            let _ = reaper_app.browser_control.reap();
            frames.tick();
            std::thread::sleep(Duration::from_millis(200));
        }
        frames.shutdown();
    });
    let active = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                // The listener is non-blocking only to poll shutdown; the
                // per-connection handlers expect blocking streams. On
                // macOS/BSD an accepted socket inherits O_NONBLOCK from
                // the listener, which would break blocking reads (and
                // make disconnect watchers in SSE handlers cancel turns).
                let _ = stream.set_nonblocking(false);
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
    let _ = reaper.join();
    app.browser.stop_all();
    app.browsers.stop_all();
}
