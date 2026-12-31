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

    /// Security-sensitive mutations must not accept browser-safelisted body
    /// types. CORS response headers alone do not prevent writes using cookies
    /// or credentials injected by a trusted reverse proxy.
    fn require_capability_write(&self, config: &Config) -> Result<(), HttpError> {
        let single = |key| {
            let mut values = self.headers.iter().filter(|(name, _)| name == key);
            let first = values.next().map(|(_, value)| value.as_str());
            if values.next().is_some() {
                Err(HttpError::new(400, "duplicate capability request header"))
            } else {
                Ok(first)
            }
        };
        let content_type = single("content-type")?.unwrap_or_default();
        if !content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/json")
        {
            return Err(HttpError::new(
                415,
                "capability writes require application/json",
            ));
        }
        let site = single("sec-fetch-site")?;
        let origin = single("origin")?;
        // Non-browser authenticated clients need not send Origin. Reject an
        // inconsistent cross-site/same-site browser request even without one.
        if origin.is_none() {
            return if matches!(site, None | Some("same-origin" | "none")) {
                Ok(())
            } else {
                Err(HttpError::new(403, "origin not allowed"))
            };
        }
        if origin_allowed(config, origin) {
            return Ok(());
        }
        let origin = origin.unwrap_or_default();
        let host = single("host")?.unwrap_or_default();
        let authority = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"));
        let valid_authority = !host.is_empty()
            && host.is_ascii()
            && !host.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(c, '/' | '\\' | '?' | '#' | '@' | ',' | '%')
            });
        // Fetch Metadata is a forbidden request header in browsers. Require
        // a real same-origin signal plus the exact Host for HTTPS behind TLS
        // termination; do not infer trust from arbitrary forwarded headers.
        // Direct HTTP clients without Fetch Metadata can use exact HTTP origin.
        let same_origin = valid_authority
            && authority == Some(host)
            && (site == Some("same-origin")
                || (site.is_none()
                    && origin.starts_with("http://")
                    && matches!(single("x-forwarded-proto")?, None | Some("http"))));
        if same_origin {
            Ok(())
        } else {
            Err(HttpError::new(403, "origin not allowed"))
        }
    }

    pub(crate) fn capability_json(&self, config: &Config) -> Result<Value, HttpError> {
        if self.method != "GET" {
            self.require_capability_write(config)?;
        }
        self.json()
    }

    pub(crate) fn session_capability_json(&self, config: &Config) -> Result<Value, HttpError> {
        let body = self.json()?;
        if body.get("capabilities").is_some() {
            self.require_capability_write(config)?;
        }
        Ok(body)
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
        415 => "Unsupported Media Type",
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

pub(crate) fn health_response(
    app: &crate::app::App,
    stream: &mut TcpStream,
) -> Result<(), HttpError> {
    json_response(
        stream,
        200,
        &serde_json::json!({
            "ok": true,
            "version": crate::VERSION,
            "transcriptPagination": true,
            "sessionMetadata": true,
            "durableTextSubmission": true,
            "sandbox": app.sandbox_kind(),
            "provider": app.config.provider.kind,
        }),
        None,
    )
}

pub(crate) fn json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    json_bytes_status(
        stream,
        status,
        &serde_json::to_vec(body).map_err(|e| HttpError::new(500, e.to_string()))?,
        cookie,
    )
}

pub(crate) fn json_bytes(
    stream: &mut TcpStream,
    body: &[u8],
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    json_bytes_status(stream, 200, body, cookie)
}

fn json_bytes_status(
    stream: &mut TcpStream,
    status: u16,
    text: &[u8],
    cookie: Option<&str>,
) -> Result<(), HttpError> {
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
        .and_then(|_| stream.write_all(text))
        .map_err(|e| HttpError::new(500, e.to_string()))
}

#[path = "http_io_ratelimit.rs"]
mod ratelimit;

pub(crate) use ratelimit::{audit_rate_limited, rate_limited_body, send_rate_limited};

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
        415 => "UnsupportedMediaType",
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
        assert_eq!(tag_for_status(415), "UnsupportedMediaType");
        assert_eq!(tag_for_status(429), "RateLimited");
        assert_eq!(tag_for_status(500), "InternalError");
        assert_eq!(tag_for_status(502), "BadGateway");
    }
}
