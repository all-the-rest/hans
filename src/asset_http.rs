//! Explicit owned-session retained-original operations. The central router
//! authenticates every request before dispatching here; receipt IDs are not
//! authority and no operation accepts a host or workspace destination path.
use crate::asset_admission::{Admission, ASSET_TRANSFER};
use crate::asset_store::AssetSummary;
use crate::db::now_ms;
use crate::http::{send_rate_limited, App};
use crate::http_io::{audit_rate_limited, json_response, response_headers, HttpError, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpStream;
// One retained-original data-plane operation at a time globally, admitted
// by bounded owner-fair FIFO so repeated work by one owner cannot starve
// another. Metadata-only operations remain independent.
fn permit(owner: &str) -> Result<Admission<'static>, HttpError> {
    ASSET_TRANSFER
        .acquire(owner)
        .ok_or_else(|| HttpError::new(429, "asset transfer busy"))
}

fn valid_ref(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn binary_action(action: &str) -> Option<&str> {
    let receipt = action
        .strip_prefix("assets/uploads/")?
        .strip_suffix("/content")?;
    valid_ref(receipt).then_some(receipt)
}

/// The same exact action classifier is used by parser and handler. Every
/// other method/path retains the existing legacy complete-body parser.
pub(crate) fn is_binary_upload(method: &str, path: &str) -> bool {
    if method != "POST" {
        return false;
    }
    let path = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    let Some(rest) = path.strip_prefix("/api/sessions/") else {
        return false;
    };
    let Some((session, action)) = rest.split_once('/') else {
        return false;
    };
    !session.is_empty() && binary_action(action).is_some()
}

pub(crate) fn matches(action: &str) -> bool {
    action == "assets" || action.starts_with("assets/")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BeginUpload {
    operation_ref: String,
    issued_at: i64,
    display_name: String,
    byte_length: usize,
}

fn summary_json(summary: AssetSummary) -> Value {
    json!({"id": summary.id, "displayName": summary.label.as_str(),
        "sha256": summary.digest, "byteLength": summary.byte_len})
}

fn store_error(error: String) -> HttpError {
    // Fixed ordinary outcomes only; never reflect internal database, crypto,
    // user content or child-process error strings in an HTTP response.
    match error.as_str() {
        "session not found" | "original asset not retained" => HttpError::new(404, "Not found"),
        "asset capacity exceeded" => HttpError::new(413, "asset capacity exceeded"),
        "asset receipt capacity exceeded" | "materialization busy" => HttpError::new(429, "asset operation busy"),
        "asset retry required" => HttpError::new(409, "asset retry required"),
        "asset conflicting begin retry" | "asset conflicting upload intent" | "asset conflicting retry" => HttpError::new(409, "asset operation conflicts with previous intent"),
        "invalid asset display label" | "invalid asset operation reference" => HttpError::new(400, "invalid asset operation"),
        "workspace copy or pending operation conflicts with retained original" => HttpError::new(409, "workspace copy conflicts with retained original"),
        "materialization result uncertain; retry explicitly to reconcile; pending cleanup not confirmed" => HttpError::new(409, "materialization result uncertain; retry explicitly to reconcile"),
        "asset encryption is required" => HttpError::new(503, "asset storage unavailable"),
        _ => HttpError::new(500, "asset operation failed"),
    }
}

fn attachment_headers(length: usize, cookie: Option<&str>) -> String {
    let mut headers = response_headers(200, "application/octet-stream", length, cookie);
    // Existing response_headers ends with the empty header line. Use a fixed
    // inert attachment disposition; descriptive file names remain metadata.
    if headers.ends_with("\r\n\r\n") {
        headers.truncate(headers.len() - 2);
    }
    headers.push_str("content-disposition: attachment\r\n\r\n");
    headers
}

fn write_response_parts(
    mut write: impl FnMut(&[u8]) -> std::io::Result<usize>,
    headers: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    for mut part in [headers.as_bytes(), bytes] {
        while !part.is_empty() {
            let limit = part.len().min(64 * 1024);
            let written = write(&part[..limit])?;
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            part = &part[written..];
        }
    }
    Ok(())
}

fn write_original_response(stream: &mut TcpStream, headers: &str, bytes: &[u8]) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    // Terminal once writing starts: an interrupted response must close the
    // connection, not propagate a second HTTP error after partial headers/data.
    let _ = write_response_parts(
        |part| {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(std::io::ErrorKind::TimedOut)?;
            stream.set_write_timeout(Some(remaining))?;
            stream.write(part)
        },
        headers,
        bytes,
    );
}

fn empty_body(request: &Request) -> Result<(), HttpError> {
    if request
        .json()?
        .as_object()
        .is_some_and(|body| body.is_empty())
    {
        Ok(())
    } else {
        Err(HttpError::new(
            400,
            "asset operation does not accept additional fields",
        ))
    }
}

/// Called only from the existing central authenticated session-action route.
/// The established owner decision is used for every catalog operation,
/// including reads; ordinary session sharing is not an asset export grant.
pub(crate) struct AssetRoute<'a> {
    pub(crate) app: &'a App,
    pub(crate) stream: &'a mut TcpStream,
    pub(crate) cookie: Option<&'a str>,
    pub(crate) session: &'a str,
    pub(crate) owner: &'a str,
    pub(crate) public_allowed: bool,
    pub(crate) grants_allowed: bool,
    pub(crate) request: &'a Request,
    // Authenticated client address, used only for the standard audit row.
    pub(crate) ip: Option<&'a str>,
}

fn audit(app: &App, owner: &str, action: &str, reference: &str, ip: Option<&str>) {
    // Fixed action plus non-content identifiers only: no display name, byte
    // count, digest, relative path, bytes or secrets ever enter audit_log.
    app.store.audit_best_effort(owner, action, reference, ip);
}

pub(crate) fn handle(route: AssetRoute<'_>, action: &str) -> Result<(), HttpError> {
    let AssetRoute {
        app,
        stream,
        cookie,
        session,
        owner,
        public_allowed,
        grants_allowed,
        request,
        ip,
    } = route;
    if let Err(error) =
        crate::session_http::owned_session(app, session, owner, public_allowed, grants_allowed)
    {
        return crate::session_http::send_scope_error(stream, cookie, error);
    }
    // `handle` writes the stream directly for successful operations, so the
    // rate-limit response is emitted here rather than returned to the router.
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("assets:{owner}"),
        300,
        60_000,
        now_ms().max(0) as u64,
    ) {
        audit_rate_limited(
            app,
            &format!("assets:{owner}"),
            owner,
            "asset.rate_limited",
            ip,
        );
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    if request.method == "POST" {
        if let Some(receipt) = binary_action(action) {
            request.require_asset_write(&app.config, true)?;
            let _reservation = permit(owner)?;
            let length = request.deferred_asset_length()?;
            // No complete original is read until current owner/session,
            // receipt intent, exact length and bounded capacity are admitted.
            let admission = app
                .store
                .admit_asset_upload(owner, session, receipt, length)
                .map_err(store_error)?;
            let bytes = request.consume_asset_body(stream, admission.declared_len)?;
            let id = app
                .store
                .commit_asset_upload(owner, session, receipt, admission.label.as_str(), &bytes)
                .map_err(store_error)?;
            audit(
                app,
                owner,
                "asset.upload.commit",
                &format!("{session}:{id}"),
                ip,
            );
            let summary = app
                .store
                .asset_summary(owner, session, &id)
                .map_err(store_error)?
                .ok_or_else(|| HttpError::new(409, "asset result no longer retained"))?;
            return json_response(stream, 200, &summary_json(summary), cookie);
        }
    }
    match (action, request.method.as_str()) {
        ("assets", "GET") => {
            let values = app
                .store
                .list_original_assets(owner, session)
                .map_err(store_error)?
                .into_iter()
                .map(summary_json)
                .collect::<Vec<_>>();
            return json_response(stream, 200, &json!({"data": values}), cookie);
        }
        ("assets/uploads", "POST") => {
            request.require_asset_write(&app.config, false)?;
            let body: BeginUpload = serde_json::from_value(request.json()?)
                .map_err(|_| HttpError::new(400, "invalid asset upload intent"))?;
            let receipt = app
                .store
                .begin_asset_upload(
                    owner,
                    session,
                    &body.operation_ref,
                    body.issued_at,
                    &body.display_name,
                    body.byte_length,
                )
                .map_err(store_error)?;
            return json_response(
                stream,
                200,
                &json!({"id": receipt.id, "expiresAt": receipt.expires_at}),
                cookie,
            );
        }
        ("assets/uploads", "GET") => {
            let pending = app.store.pending_asset_uploads(owner, session).map_err(store_error)?
                .into_iter().map(|upload| json!({"id": upload.receipt.id,
                    "expiresAt": upload.receipt.expires_at, "operationReference": upload.client_reference,
                    "displayName": upload.label.as_str(), "byteLength": upload.declared_len}))
                .collect::<Vec<_>>();
            return json_response(stream, 200, &json!({"data": pending}), cookie);
        }
        _ => {}
    }
    if request.method == "DELETE" {
        if let Some(receipt) = action
            .strip_prefix("assets/uploads/")
            .filter(|value| valid_ref(value))
        {
            request.require_asset_write(&app.config, false)?;
            empty_body(request)?;
            let cancelled = app
                .store
                .cancel_asset_upload(owner, session, receipt)
                .map_err(store_error)?;
            if cancelled {
                audit(
                    app,
                    owner,
                    "asset.upload.cancel",
                    &format!("{session}:{receipt}"),
                    ip,
                );
            }
            return json_response(stream, 200, &json!({"cancelled": cancelled}), cookie);
        }
    }
    let rest = action
        .strip_prefix("assets/")
        .ok_or_else(|| HttpError::new(404, "Not found"))?;
    let (id, operation) = rest
        .split_once('/')
        .map_or((rest, None), |(id, suffix)| (id, Some(suffix)));
    if !valid_ref(id) {
        return Err(HttpError::new(404, "Not found"));
    }
    match (operation, request.method.as_str()) {
        (None, "GET") => {
            let summary = app
                .store
                .asset_summary(owner, session, id)
                .map_err(store_error)?
                .ok_or_else(|| HttpError::new(404, "Not found"))?;
            json_response(stream, 200, &summary_json(summary), cookie)
        }
        (Some("content"), "GET") => {
            let _reservation = permit(owner)?;
            let original = app
                .store
                .download_asset(owner, session, id)
                .map_err(store_error)?
                .ok_or_else(|| HttpError::new(404, "Not found"))?;
            audit(app, owner, "asset.download", &format!("{session}:{id}"), ip);
            // The retained original is inert binary; the descriptive label
            // is never a response header, media assertion or host path.
            let headers = attachment_headers(original.bytes.len(), cookie);
            write_original_response(stream, &headers, &original.bytes);
            Ok(())
        }
        (Some("preview"), "GET") => {
            let _reservation = permit(owner)?;
            let original = app
                .store
                .generated_preview_asset(owner, session, id)
                .map_err(store_error)?
                .ok_or_else(|| HttpError::new(404, "Not found"))?;
            // Decode and re-encode bounded raster pixels only. Never serve the
            // original inline, even when its label claims to be an image.
            let image = crate::image_rendition::normalize_image(&original.bytes)
                .map_err(|_| HttpError::new(404, "No image preview"))?;
            let headers = response_headers(200, image.mime, image.bytes.len(), cookie);
            write_original_response(stream, &headers, &image.bytes);
            Ok(())
        }
        (None, "DELETE") => {
            request.require_asset_write(&app.config, false)?;
            empty_body(request)?;
            if !app
                .store
                .remove_original_asset(owner, session, id)
                .map_err(store_error)?
            {
                return Err(HttpError::new(404, "Not found"));
            }
            audit(app, owner, "asset.remove", &format!("{session}:{id}"), ip);
            json_response(stream, 200, &json!({"removed": true}), cookie)
        }
        (Some("materialize"), "POST") => {
            request.require_asset_write(&app.config, false)?;
            empty_body(request)?;
            let _reservation = permit(owner)?;
            let relative = app
                .store
                .materialize_original_asset(&app.sandbox, owner, session, id, None)
                .map_err(store_error)?;
            audit(
                app,
                owner,
                "asset.materialize",
                &format!("{session}:{id}"),
                ip,
            );
            json_response(stream, 200, &json!({"relativeReference": relative}), cookie)
        }
        _ => Err(HttpError::new(404, "Not found")),
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn original_response_is_an_inert_attachment() {
        let headers = attachment_headers(3, None);
        assert!(headers.contains("content-type: application/octet-stream\r\n"));
        assert!(headers.contains("content-disposition: attachment\r\n"));
        assert!(headers.contains("cache-control: no-store\r\n"));
        assert!(headers.ends_with("\r\n\r\n"));
    }

    #[test]
    fn ordinary_interrupted_response_stops_writing() {
        let mut writes = 0;
        let result = write_response_parts(
            |part| {
                writes += 1;
                if writes == 1 {
                    Ok(part.len())
                } else {
                    Err(std::io::ErrorKind::BrokenPipe.into())
                }
            },
            "ordinary header",
            b"abc",
        );
        assert!(result.is_err());
        assert_eq!(writes, 2);
    }
}
