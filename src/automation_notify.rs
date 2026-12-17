//! Optional notification rule of an automation action (#100).
//!
//! A leaf contract next to the sealed action schema: the rule is stored inside
//! the owner-sealed action JSON, validated on create/update and re-read at run
//! time. `destination: new-thread` is only valid for prompt actions, whose
//! result can be delivered into a session.

use serde_json::Value;

/// Parsed `notify: {on, destination}`. `destination` defaults to `same`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotifyRule {
    pub(crate) on: String,
    pub(crate) destination: String,
}

/// Strict parser. Absent = no notification. Unknown keys/values and
/// `new-thread` on a non-prompt action are hard errors (400 at the API).
pub(crate) fn parse_notify(action: &Value, kind: &str) -> Result<Option<NotifyRule>, String> {
    let Some(notify) = action.get("notify") else {
        return Ok(None);
    };
    let object = notify
        .as_object()
        .ok_or_else(|| "notify must be an object".to_string())?;
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "on" | "destination"))
    {
        return Err(format!("notify: unknown field: {key}"));
    }
    let on = match object.get("on") {
        Some(Value::String(text)) if matches!(text.as_str(), "finished" | "failed" | "always") => {
            text.clone()
        }
        Some(_) => {
            return Err("notify.on must be \"finished\", \"failed\" or \"always\"".to_string())
        }
        None => return Err("notify.on is required".to_string()),
    };
    let destination = match object.get("destination") {
        None => "same".to_string(),
        Some(Value::String(text)) if matches!(text.as_str(), "same" | "new-thread") => text.clone(),
        Some(_) => return Err("notify.destination must be \"same\" or \"new-thread\"".to_string()),
    };
    if destination == "new-thread" && kind != "prompt" {
        return Err("notify.destination \"new-thread\" requires a prompt action".to_string());
    }
    Ok(Some(NotifyRule { on, destination }))
}

/// Whether a rule fires for one settled run. `finished` is a successful run
/// (a paused/skipped prompt does not count), `failed` an error, `always`
/// every settled outcome (including `skipped`).
pub(crate) fn notify_matches(rule: &NotifyRule, outcome: &str) -> bool {
    match rule.on.as_str() {
        "always" => true,
        "finished" => outcome == "finished",
        "failed" => outcome == "failed",
        _ => false,
    }
}
