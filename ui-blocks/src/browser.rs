//! Shared API helpers for the owner-only browser surface (#92).
//!
//! These are pure wire-format helpers used by both Rune clients. They only
//! build/validate paths and bodies: authentication stays in the platform
//! transport (Basic auth/cookie), no token is ever put in a URL and no image
//! bytes are decoded here. Rendering the authenticated JPEG still into a
//! scrollable pane remains client work; these helpers keep both clients from
//! drifting in what they send and expect.

use serde_json::{json, Value};

pub const ACTIONS: &[&str] = &[
    "click", "hover", "fill", "scroll", "press", "select", "focus",
];
pub const MAX_ARGS_BYTES: usize = 4096;

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

/// Authenticated frame URL path. No query string, token or page URL is
/// included; the client transport adds Basic auth the same way as every
/// other API call.
pub fn frame_path(session_id: &str, frame_id: &str) -> Result<String, String> {
    if !valid_id(session_id) || !valid_id(frame_id) {
        return Err("invalid session or frame id".to_string());
    }
    Ok(format!(
        "/api/sessions/{session_id}/browser/frames/{frame_id}"
    ))
}

/// Strict remote-action body. A client can never ask for `evaluate`, raw CDP,
/// a URL or an oversized argument payload; the server repeats the same checks.
pub fn action_body(
    attachment_id: &str,
    action: &str,
    tab_id: &str,
    args: &Value,
) -> Result<String, String> {
    if !valid_id(attachment_id) || !valid_id(tab_id) {
        return Err("invalid attachment or tab id".to_string());
    }
    if !ACTIONS.contains(&action) {
        return Err("unknown browser action".to_string());
    }
    if !args.is_object() {
        return Err("args must be a JSON object".to_string());
    }
    let size = serde_json::to_vec(args)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if size > MAX_ARGS_BYTES {
        return Err("args exceed 4 KiB".to_string());
    }
    fn forbidden(value: &Value) -> bool {
        match value {
            Value::Object(object) => object.keys().any(|key| {
                matches!(
                    key.as_str(),
                    "url" | "evaluate" | "expression" | "script" | "cdp"
                ) || forbidden(&object[key])
            }),
            Value::Array(items) => items.iter().any(forbidden),
            _ => false,
        }
    }
    if forbidden(args) {
        return Err("args contain a forbidden field".to_string());
    }
    serde_json::to_string(&json!({
        "attachmentID": attachment_id,
        "action": action,
        "tabID": tab_id,
        "args": args,
    }))
    .map_err(|error| error.to_string())
}

pub fn control_path(session_id: &str) -> Result<String, String> {
    if !valid_id(session_id) {
        return Err("invalid session id".to_string());
    }
    Ok(format!("/api/sessions/{session_id}/browser/control"))
}

pub fn control_body(control: &str, release: Option<bool>) -> Result<String, String> {
    if !matches!(control, "agent" | "owner") {
        return Err("control must be agent or owner".to_string());
    }
    let mut body = json!({"control": control});
    if let Some(release) = release {
        body["release"] = json!(release);
    }
    serde_json::to_string(&body).map_err(|error| error.to_string())
}

/// Parse the owner-visible control response without exposing page data.
pub fn parse_control_view(text: &str) -> Result<(String, Option<i64>), String> {
    let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let control = value
        .get("control")
        .and_then(Value::as_str)
        .ok_or("control is missing")?;
    if !matches!(control, "agent" | "owner") {
        return Err("invalid control value".to_string());
    }
    Ok((
        control.to_string(),
        value.get("leaseExpiresAt").and_then(Value::as_i64),
    ))
}

/// Parsed `browser.frame` payload: `(frameID, tabID, attachmentID, width,
/// height, seq)`. Dimensions are `None` when the server published `null`.
pub type FrameEvent = (String, String, String, Option<u32>, Option<u32>, u64);

/// Parse the ids/status-only `browser.frame` event payload.
///
/// `width`/`height` are the encoded JPEG size or `None` when the server could
/// not read the frame header (published as `null`, never a guessed value).
pub fn parse_frame_event(data: &Value) -> Result<FrameEvent, String> {
    let frame = data
        .get("frameID")
        .and_then(Value::as_str)
        .ok_or("frameID is missing")?;
    let tab = data
        .get("tabID")
        .and_then(Value::as_str)
        .ok_or("tabID is missing")?;
    let attachment = data
        .get("attachmentID")
        .and_then(Value::as_str)
        .ok_or("attachmentID is missing")?;
    if !valid_id(frame) || !valid_id(tab) || !valid_id(attachment) {
        return Err("invalid frame event ids".to_string());
    }
    let dimension = |field: &str| {
        data.get(field)
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
    };
    Ok((
        frame.to_string(),
        tab.to_string(),
        attachment.to_string(),
        dimension("width"),
        dimension("height"),
        data.get("seq").and_then(Value::as_u64).unwrap_or(0),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_paths_are_token_free_and_ids_are_strict() {
        assert_eq!(
            frame_path("ses_1", "bfr_abc").unwrap(),
            "/api/sessions/ses_1/browser/frames/bfr_abc"
        );
        assert!(frame_path("ses/1", "bfr_abc").is_err());
        assert!(frame_path("ses_1", "../etc").is_err());
        assert_eq!(
            control_path("ses_1").unwrap(),
            "/api/sessions/ses_1/browser/control"
        );
    }

    #[test]
    fn action_bodies_are_whitelisted_and_bounded() {
        let body = action_body("att_1", "click", "tab-1", &json!({"x": 1, "y": 2})).unwrap();
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["attachmentID"], "att_1");
        assert_eq!(value["action"], "click");
        assert!(action_body("att_1", "evaluate", "tab-1", &json!({})).is_err());
        assert!(action_body("att_1", "click", "tab-1", &json!({"url": "http://x"})).is_err());
        assert!(action_body("att_1", "click", "tab-1", &json!({"x": "y".repeat(5000)})).is_err());
    }

    #[test]
    fn control_and_frame_event_helpers_are_metadata_only() {
        assert_eq!(
            control_body("owner", Some(true)).unwrap(),
            "{\"control\":\"owner\",\"release\":true}"
        );
        assert!(control_body("root", None).is_err());
        assert_eq!(
            parse_control_view("{\"control\":\"agent\",\"leaseExpiresAt\":null}").unwrap(),
            ("agent".to_string(), None)
        );
        let event = json!({
            "frameID": "bfr_1", "tabID": "tab-1", "attachmentID": "att_1",
            "width": 640, "height": 360, "seq": 2,
            "bytes": "secret", "url": "http://x"
        });
        assert_eq!(
            parse_frame_event(&event).unwrap(),
            (
                "bfr_1".to_string(),
                "tab-1".to_string(),
                "att_1".to_string(),
                Some(640),
                Some(360),
                2
            )
        );
        // Unknown dimensions are explicit null, never a made-up 0.
        let unknown = json!({
            "frameID": "bfr_1", "tabID": "tab-1", "attachmentID": "att_1",
            "width": null, "height": null, "seq": 3
        });
        assert_eq!(
            parse_frame_event(&unknown).unwrap(),
            (
                "bfr_1".to_string(),
                "tab-1".to_string(),
                "att_1".to_string(),
                None,
                None,
                3
            )
        );
        // Missing fields are unknown too.
        let missing = json!({
            "frameID": "bfr_1", "tabID": "tab-1", "attachmentID": "att_1"
        });
        let parsed = parse_frame_event(&missing).unwrap();
        assert_eq!((parsed.3, parsed.4), (None, None));
    }
}
