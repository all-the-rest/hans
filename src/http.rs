use crate::agent::Agent;
use crate::agents;
use crate::auth::{authenticate, parse_basic, Auth, AuthError, COOKIE_NAME, COOKIE_TTL_SECONDS};
use crate::config::Config;
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::http_path::decode_segment;
use crate::ratelimit::RateLimiter;
use crate::sandbox::{Sandbox, UidResolver};
use crate::VERSION;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const UI: &str = include_str!("../assets/ui.html");
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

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
        let mcp = Arc::new(crate::mcp::McpManager::with_events_enabled(
            &config.mcp,
            config.automations.enabled,
        ));
        let events = Arc::new(crate::events::EventBus::new());
        let models = Arc::new(crate::models::ModelRegistry::from_config(&config)?);
        // One shared default provider instance: the registry owns it, so
        // key rotation and model resolution act on the same provider.
        let provider = models
            .resolve(None)
            .map(|(_, provider)| provider)
            .unwrap_or_else(|| Arc::new(crate::provider::NoProvider));
        let jobs = Arc::new(crate::jobs::JobRegistry::new());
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
            gates,
            models,
            jobs,
        })
    }

    pub fn sandbox_kind(&self) -> &'static str {
        self.sandbox.kind_str()
    }
}

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn query_param(&self, name: &str) -> Option<&str> {
        self.query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then_some(value)
        })
    }

    pub(crate) fn json(&self) -> Result<Value, HttpError> {
        if self.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&self.body).map_err(|_| HttpError::new(400, "invalid JSON body"))
    }
}

pub(crate) struct HttpError {
    status: u16,
    message: String,
}

impl HttpError {
    pub(crate) fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        411 => "Length Required",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn read_request(stream: &mut TcpStream) -> Result<Request, HttpError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(HttpError::new(413, "request headers too large"));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|_| HttpError::new(400, "cannot read request"))?;
        if read == 0 {
            return Err(HttpError::new(400, "empty request"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpError::new(400, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpError::new(400, "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpError::new(400, "missing path"))?
        .to_string();
    if method.is_empty() || target.is_empty() {
        return Err(HttpError::new(400, "malformed request line"));
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HttpError::new(400, "malformed header"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    if let Some(encoding) = headers
        .iter()
        .find(|(name, _)| name == "transfer-encoding")
        .map(|(_, value)| value.to_ascii_lowercase())
    {
        if encoding.contains("chunked") {
            return Err(HttpError::new(
                411,
                "chunked request bodies are not supported",
            ));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map(|(_, value)| value.parse::<usize>())
        .transpose()
        .map_err(|_| HttpError::new(400, "invalid content-length"))?
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(HttpError::new(413, "request body too large"));
    }
    let body_start = header_end + 4;
    let mut body = buffer[body_start.min(buffer.len())..].to_vec();
    while body.len() < content_length {
        let read = stream
            .read(&mut chunk)
            .map_err(|_| HttpError::new(400, "cannot read request body"))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

thread_local! {
    /// CORS headers for the current connection, computed once from the request
    /// `Origin` and the operator's allowlist. Each connection has its own
    /// thread, so this stays independent of the other clients.
    static CORS: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(crate) fn cors_headers() -> String {
    CORS.with(|cell| cell.borrow().clone())
}

fn origin_allowed(config: &crate::config::Config, origin: Option<&str>) -> bool {
    origin.is_some_and(|origin| {
        config
            .web
            .cors_origins
            .iter()
            .any(|allowed| allowed == origin)
    })
}

/// Only an explicitly configured, exact origin gets CORS headers. No wildcard
/// and no credentialed requests: the web client sends Basic auth explicitly.
fn prepare_cors(app: &App, request: &Request) {
    let headers = if origin_allowed(&app.config, request.header("origin")) {
        let origin = request.header("origin").unwrap_or_default();
        format!(
            "access-control-allow-origin: {origin}\r\naccess-control-allow-headers: authorization, content-type\r\naccess-control-allow-methods: GET, POST, PATCH, DELETE, OPTIONS\r\naccess-control-expose-headers: retry-after\r\nvary: origin\r\n"
        )
    } else {
        String::new()
    };
    CORS.with(|cell| *cell.borrow_mut() = headers);
}

fn response_headers(
    status: u16,
    content_type: &str,
    length: usize,
    cookie: Option<&str>,
) -> String {
    let mut headers = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\nx-content-type-options: nosniff\r\nx-frame-options: DENY\r\nreferrer-policy: no-referrer\r\n",
        status,
        status_text(status),
        content_type,
        length
    );
    if status == 401 {
        headers.push_str("www-authenticate: Basic realm=\"Hans\", charset=\"UTF-8\"\r\n");
    }
    if let Some(cookie) = cookie {
        headers.push_str(&format!("set-cookie: {cookie}\r\n"));
    }
    headers.push_str(&CORS.with(|cell| cell.borrow().clone()));
    headers.push_str("\r\n");
    headers
}

pub(crate) fn json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let text = body.to_string();
    stream
        .write_all(
            response_headers(
                status,
                "application/json; charset=utf-8",
                text.len(),
                cookie,
            )
            .as_bytes(),
        )
        .and_then(|_| stream.write_all(text.as_bytes()))
        .map_err(|e| HttpError::new(500, e.to_string()))
}

pub(crate) fn send_rate_limited(
    stream: &mut TcpStream,
    retry_after_ms: u64,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let text = json!({"_tag": "RateLimited", "message": "too many requests"}).to_string();
    let seconds = retry_after_ms.div_ceil(1000).max(1);
    let mut headers = response_headers(429, "application/json; charset=utf-8", text.len(), cookie);
    headers = headers.replace(
        "cache-control: no-store\r\n",
        &format!("cache-control: no-store\r\nretry-after: {seconds}\r\n"),
    );
    stream
        .write_all(headers.as_bytes())
        .and_then(|_| stream.write_all(text.as_bytes()))
        .map_err(|e| HttpError::new(500, e.to_string()))
}

fn send_error(stream: &mut TcpStream, status: u16, message: &str) {
    let tag = match status {
        401 => "UnauthorizedError",
        403 => "ForbiddenError",
        404 => "NotFoundError",
        409 => "SessionBusy",
        413 => "PayloadTooLarge",
        500 => "InternalError",
        _ => "BadRequest",
    };
    let _ = json_response(
        stream,
        status,
        &json!({"_tag": tag, "message": message}),
        None,
    );
}

fn public_user(config: &Config, username: &str) -> Value {
    let role = config
        .user(username)
        .map(|user| user.role.as_str())
        .unwrap_or("user");
    json!({"username": username, "role": role})
}

fn forbidden(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    json_response(
        stream,
        403,
        &json!({"_tag": "ForbiddenError", "message": "sharing is not allowed for this session"}),
        cookie,
    )
}

fn share_body(store: &Store, id: &str, owner: &str) -> Result<Value, HttpError> {
    let (users, public) = store
        .shares(id, owner)
        .map_err(|e| HttpError::new(500, e))?
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    Ok(json!({"owner": owner, "users": users, "public": public}))
}

fn cookie_for(auth: &Auth, request: &Request) -> Option<String> {
    let cookie = auth.issue_cookie.as_ref()?;
    let secure = if request.header("x-forwarded-proto") == Some("https") {
        "; Secure"
    } else {
        ""
    };
    Some(format!(
        "{COOKIE_NAME}={cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age={COOKIE_TTL_SECONDS}{secure}"
    ))
}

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
        "/api/sessions" if request.method == "GET" => {
            // The readable set starts with the owner's own sessions and only
            // widens when the operator's switches allow it; filters narrow it.
            let mut sessions = app
                .store
                .list_readable_sessions(&username, public_allowed, grants_allowed)
                .map_err(|e| HttpError::new(500, e))?;
            if let Some(search) = request.query_param("search").and_then(decode_segment) {
                let needle = search.trim().to_lowercase();
                sessions.retain(|session| {
                    session.title.to_lowercase().contains(&needle)
                        || session.agent.to_lowercase().contains(&needle)
                        || session.id.contains(&needle)
                });
            }
            if let Some(parent) = request.query_param("parentID").and_then(decode_segment) {
                if parent.is_empty() {
                    sessions.retain(|session| session.parent_id.is_none());
                } else if app
                    .store
                    .get_readable_session(&parent, &username, public_allowed, grants_allowed)
                    .map_err(|e| HttpError::new(500, e))?
                    .is_some()
                {
                    sessions
                        .retain(|session| session.parent_id.as_deref() == Some(parent.as_str()));
                } else {
                    // A foreign or unknown parent reveals nothing, not even its existence.
                    sessions.clear();
                }
            }
            let data: Vec<Value> = sessions
                .iter()
                .map(|s| crate::models_http::session_value(app, s))
                .collect();
            json_response(stream, 200, &json!({"data": data}), cookie.as_deref())
        }
        "/api/sessions" if request.method == "POST" => {
            let body = request.json()?;
            let title = body.get("title").and_then(Value::as_str).unwrap_or("");
            let agent = body
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or(agents::default_agent().id);
            if !agents::is_valid(agent) {
                let valid: Vec<&str> = agents::AGENTS.iter().map(|spec| spec.id).collect();
                return json_response(
                    stream,
                    400,
                    &json!({
                        "_tag": "BadRequest",
                        "message": format!("unknown agent: {agent}"),
                        "agents": valid,
                    }),
                    cookie.as_deref(),
                );
            }
            let requested = match crate::models_http::requested_model(&body) {
                Ok(value) => value,
                Err(message) => {
                    return crate::models_http::unknown_model(
                        stream,
                        app,
                        cookie.as_deref(),
                        message,
                    );
                }
            };
            if let Some(id) = &requested {
                if !app.models.contains(id) {
                    return crate::models_http::unknown_model(
                        stream,
                        app,
                        cookie.as_deref(),
                        format!("unknown model: {id}"),
                    );
                }
            }
            // Absent model: the registry default is stored explicitly.
            let model_id = requested.or_else(|| {
                let default = app.models.default_id();
                (!default.is_empty()).then_some(default)
            });
            let session = app
                .store
                .create_agent_session_model(&username, title, agent, None, model_id.as_deref())
                .map_err(|e| HttpError::new(500, e))?;
            app.store.audit_best_effort(
                &username,
                "session.create",
                &session.id,
                ip_text.as_deref(),
            );
            app.events.publish(
                &username,
                "session.created",
                json!({"sessionId": session.id, "agent": session.agent}),
            );
            json_response(
                stream,
                201,
                &crate::models_http::session_value(app, &session),
                cookie.as_deref(),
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
            crate::automation_http::respond_http(
                stream,
                cookie.as_deref(),
                crate::mcp_http::handle(app, path, &request.method, &username, ip_text.as_deref()),
            )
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
                (None, "GET") => {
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
                    let messages = app
                        .store
                        .list_readable_messages(
                            &session_id,
                            &username,
                            public_allowed,
                            grants_allowed,
                            1000,
                        )
                        .map_err(|e| HttpError::new(500, e))?;
                    let mut body = crate::models_http::session_value(app, &session);
                    body["messages"] = serde_json::to_value(messages).unwrap_or(Value::Null);
                    // Decrypted with the row's owner, so readers of a shared
                    // session can see the goal without owning its key.
                    let goal = crate::goals::load(&app.store, &session.id)
                        .map_err(|e| HttpError::new(500, e))?;
                    body["goal"] = serde_json::to_value(goal).unwrap_or(Value::Null);
                    if session.username == username {
                        body["pendingAutomations"] = json!(app
                            .store
                            .pending_inbox_count(&session.id, &username)
                            .map_err(|e| HttpError::new(500, e))?);
                    }
                    json_response(stream, 200, &body, cookie.as_deref())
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
                (None, "PATCH") => {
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
                    let body = request.json()?;
                    // Title and/or model. A body with neither keeps the
                    // historical "title is required" contract; title-only
                    // and model-only updates are both accepted. (W3 adds
                    // pinned/archived on this same route.)
                    let title = body.get("title").and_then(Value::as_str);
                    let requested = match crate::models_http::requested_model(&body) {
                        Ok(value) => value,
                        Err(message) => {
                            return crate::models_http::unknown_model(
                                stream,
                                app,
                                cookie.as_deref(),
                                message,
                            );
                        }
                    };
                    if title.is_none() && requested.is_none() {
                        return json_response(
                            stream,
                            400,
                            &json!({"_tag": "BadRequest", "message": "title is required"}),
                            cookie.as_deref(),
                        );
                    }
                    if let Some(id) = &requested {
                        if !app.models.contains(id) {
                            return crate::models_http::unknown_model(
                                stream,
                                app,
                                cookie.as_deref(),
                                format!("unknown model: {id}"),
                            );
                        }
                    }
                    if let Some(title) = title {
                        if title.trim().is_empty() {
                            return json_response(
                                stream,
                                400,
                                &json!({"_tag": "BadRequest", "message": "title is required"}),
                                cookie.as_deref(),
                            );
                        }
                        app.store
                            .rename_session(&session_id, &username, title.trim())
                            .map_err(|e| HttpError::new(500, e))?;
                    }
                    if let Some(id) = &requested {
                        app.store
                            .set_session_model(&session_id, &username, id)
                            .map_err(|e| HttpError::new(500, e))?;
                    }
                    app.store.audit_best_effort(
                        &username,
                        "session.update",
                        &session_id,
                        ip_text.as_deref(),
                    );
                    app.events.publish(
                        &username,
                        "session.updated",
                        json!({"sessionId": session_id, "fields": ["title"]}),
                    );
                    let session = app
                        .store
                        .get_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?;
                    match session {
                        Some(session) => json_response(
                            stream,
                            200,
                            &crate::models_http::session_value(app, &session),
                            cookie.as_deref(),
                        ),
                        None => Err(HttpError::new(404, "Not found")),
                    }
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
                    app.store
                        .delete_session(&session_id, &username)
                        .map_err(|e| HttpError::new(500, e))?;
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
                            );
                        }
                    };
                    if let Some(id) = &model_override {
                        if !app.models.contains(id) {
                            return crate::models_http::unknown_model(
                                stream,
                                app,
                                cookie.as_deref(),
                                format!("unknown model: {id}"),
                            );
                        }
                    }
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
                    let Some(lock) = app.agent.reserve(&session_id) else {
                        return Err(HttpError::new(409, "session is already running"));
                    };
                    let cancel = app.agent.begin_turn(&session_id);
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
