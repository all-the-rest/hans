//! Server-authored, fail-closed redaction for a bounded browser still.
//! Scripts run in a CDP isolated world, not a page-controlled JS global.

use super::cdp::CdpClient;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

const PREPARE: &str = include_str!("redaction_prepare.js");
const VERIFY: &str = include_str!("redaction_verify.js");
const REDACTION_ERROR: &str = "browser frame redaction could not be verified";

fn confirmed(value: &Value) -> bool {
    value.get("exceptionDetails").is_none()
        && value.pointer("/result/value").and_then(Value::as_bool) == Some(true)
}

pub(super) fn capture_redacted(
    client: &CdpClient,
    session: &str,
    max_width: u32,
    timeout: Duration,
    cancel: &Arc<AtomicBool>,
) -> Result<Value, String> {
    let request = |method: &str, params: Value| {
        client.request(method, params, Some(session), timeout, cancel)
    };
    let tree = request("Page.getFrameTree", json!({})).map_err(|_| REDACTION_ERROR)?;
    let frame = tree
        .pointer("/frameTree/frame/id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or(REDACTION_ERROR)?;
    let world = request(
        "Page.createIsolatedWorld",
        json!({"frameId": frame, "worldName": "hans-preview-redaction", "grantUniveralAccess": false}),
    )
    .map_err(|_| REDACTION_ERROR)?;
    let context = world
        .get("executionContextId")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)
        .ok_or(REDACTION_ERROR)?;
    let evaluate = |script: &str| {
        request(
            "Runtime.evaluate",
            json!({"expression": script, "contextId": context, "returnByValue": true}),
        )
        .map_err(|_| REDACTION_ERROR)
    };
    if !confirmed(&evaluate(PREPARE)?) {
        return Err(REDACTION_ERROR.to_string());
    }
    let capture = request(
        "Page.captureScreenshot",
        json!({
            "format": "jpeg",
            "quality": 70,
            "fromSurface": false,
            "captureBeyondViewport": false,
            "clip": {"x": 0, "y": 0, "width": max_width, "height": max_width, "scale": 1},
        }),
    );
    // Verify even if screenshot failed, to release the short-lived observer.
    // The isolated world/timer also releases it on navigation or cancellation.
    // Never return bytes if preparation was invalidated during capture.
    if !confirmed(&evaluate(VERIFY)?) {
        return Err(REDACTION_ERROR.to_string());
    }
    capture
}
