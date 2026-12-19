//! HTTP wire I/O: request parsing, CORS state, response helpers and scoped
//! error responses shared by the route dispatcher and feature modules.

use crate::auth::{Auth, COOKIE_NAME, COOKIE_TTL_SECONDS};
use crate::config::Config;
use crate::db::Store;
use crate::http::App;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn query_param(&self, name: &str) -> Option<&str> {
        self.query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then_some(value)
        })
    }

    pub(crate) fn body_len(&self) -> usize {
        self.body.len()
    }

    pub(crate) fn json(&self) -> Result<Value, HttpError> {
        if self.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&self.body).map_err(|_| HttpError::new(400, "invalid JSON body"))
    }
}

pub(crate) struct HttpError {
    pub(crate) status: u16,
    pub(crate) message: String,
    /// Context-specific `_tag` overriding the generic status mapping.
    pub(crate) tag: Option<&'static str>,
}

impl HttpError {
    pub(crate) fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            tag: None,
        }
    }

    /// Same as [`Self::new`] with an explicit `_tag` (e.g. a state conflict
    /// that must not be reported as `SessionBusy`).
    pub(crate) fn tagged(status: u16, message: impl Into<String>, tag: &'static str) -> Self {
        Self {
            tag: Some(tag),
            ..Self::new(status, message)
        }
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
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

pub(crate) fn read_request(stream: &mut TcpStream) -> Result<Request, HttpError> {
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

pub(crate) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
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

pub(crate) fn origin_allowed(config: &crate::config::Config, origin: Option<&str>) -> bool {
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
pub(crate) fn prepare_cors(app: &App, request: &Request) {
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

pub(crate) fn response_headers(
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

/// The one `429` body. `send_rate_limited` and handlers that return a
/// rate-limit `Reply` share it, so tests assert exactly what production sends.
pub(crate) fn rate_limited_body() -> Value {
    json!({"_tag": "RateLimited", "message": "too many requests"})
}

/// At most one audit row per dedupe key and minute for a rate-limited
/// request, shared by the login path and the message/command/browser/
/// attachment/session routes: a rejected request must not grow the audit
/// table (each insert takes the store lock). `key` names the bucket scope
/// (the address for login, the action plus user elsewhere); `actor` and
/// `action` are the values a served request would audit.
pub(crate) fn audit_rate_limited(
    app: &App,
    key: &str,
    actor: &str,
    action: &str,
    ip: Option<&str>,
) {
    let key = format!("audit-rate-limited:{key}");
    if app
        .limiter
        .check(&key, 1, 60_000, crate::db::now_ms().max(0) as u64)
        .is_ok()
    {
        app.store
            .audit_best_effort(actor, action, "rate-limited", ip);
    }
}

pub(crate) fn send_rate_limited(
    stream: &mut TcpStream,
    retry_after_ms: u64,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let text = rate_limited_body().to_string();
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

/// Central `_tag` for an HTTP status (issue #72): the one mapping every
/// module uses instead of per-module status→tag matches. Catalogued in
/// `docs/errors.md`; clients key on status + `_tag`, never on message
/// text. Context-specific variants stay explicit at their call sites:
/// the automation-disabled `403` (`AutomationsDisabled`), the session-busy
/// `409` (`SessionBusy`, tagged where the reservation is taken), the
/// session-PATCH CAS conflict `409` (`SessionConflict`, carried on
/// [`HttpError`]) and the MCP-run approval `409` (`ApprovalRequired`).
pub(crate) fn tag_for_status(status: u16) -> &'static str {
    match status {
        400 => "BadRequest",
        401 => "UnauthorizedError",
        403 => "ForbiddenError",
        404 => "NotFoundError",
        405 => "MethodNotAllowed",
        409 => "Conflict",
        413 => "PayloadTooLarge",
        429 => "RateLimited",
        500 => "InternalError",
        502 => "BadGateway",
        503 => "ServiceUnavailable",
        _ => "BadRequest",
    }
}

pub(crate) fn send_error(
    stream: &mut TcpStream,
    status: u16,
    message: &str,
    tag: Option<&'static str>,
) {
    // The generic status mapping is the default; a context-specific tag
    // (e.g. the session-busy 409) is passed explicitly by its call site.
    let tag = tag.unwrap_or_else(|| tag_for_status(status));
    let _ = json_response(
        stream,
        status,
        &json!({"_tag": tag, "message": message}),
        None,
    );
}

pub(crate) fn public_user(config: &Config, username: &str) -> Value {
    let role = config
        .user(username)
        .map(|user| user.role)
        .unwrap_or_else(|| "user".to_string());
    json!({"username": username, "role": role})
}

pub(crate) fn forbidden(stream: &mut TcpStream, cookie: Option<&str>) -> Result<(), HttpError> {
    json_response(
        stream,
        403,
        &json!({"_tag": "ForbiddenError", "message": "sharing is not allowed for this session"}),
        cookie,
    )
}

pub(crate) fn share_body(store: &Store, id: &str, owner: &str) -> Result<Value, HttpError> {
    let (users, public) = store
        .shares(id, owner)
        .map_err(|e| HttpError::new(500, e))?
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    Ok(json!({"owner": owner, "users": users, "public": public}))
}

pub(crate) fn cookie_for(auth: &Auth, request: &Request) -> Option<String> {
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

#[cfg(test)]
mod tag_tests {
    use super::tag_for_status;

    #[test]
    fn central_tag_mapping_is_stable() {
        assert_eq!(tag_for_status(400), "BadRequest");
        assert_eq!(tag_for_status(401), "UnauthorizedError");
        assert_eq!(tag_for_status(403), "ForbiddenError");
        assert_eq!(tag_for_status(404), "NotFoundError");
        assert_eq!(tag_for_status(405), "MethodNotAllowed");
        assert_eq!(tag_for_status(409), "Conflict");
        assert_eq!(tag_for_status(413), "PayloadTooLarge");
        assert_eq!(tag_for_status(429), "RateLimited");
        assert_eq!(tag_for_status(500), "InternalError");
        assert_eq!(tag_for_status(502), "BadGateway");
    }
}
