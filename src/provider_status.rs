//! Sanitized provider status shared by `/api/me`, the admin status route
//! and `hans doctor` (issue #60). Never includes apiKey material or a base
//! URL. The OpenCode connector status comes from the in-memory cache of the
//! last handshake/probe unless `probe` is set (admin endpoint / doctor),
//! in which case each configured OpenCode provider is probed with a bounded
//! timeout (2 s cap).

use crate::models::{EntrySnapshot, ModelRegistry};
use serde_json::{json, Value};

fn model_item(entry: &EntrySnapshot) -> Value {
    let mut item = json!({
        "id": entry.id,
        "label": entry.label,
        "kind": entry.kind,
        "hasApiKey": entry.has_api_key,
        "configured": entry.configured,
        "default": entry.is_default,
    });
    if let Some(limit) = entry.context_limit {
        item["contextLimit"] = json!(limit);
    }
    item
}

fn decision_item(entry: &EntrySnapshot) -> Value {
    json!({
        "configured": entry.configured,
        "hasApiKey": entry.has_api_key,
        "kind": entry.kind,
    })
}

fn opencode_status(entries: &[EntrySnapshot], probe: bool) -> Option<Value> {
    let opencode: Vec<&EntrySnapshot> = entries
        .iter()
        .filter(|entry| entry.kind == "opencode")
        .collect();
    if opencode.is_empty() {
        return None;
    }
    // One probe per distinct base URL (models may share a provider).
    let mut seen: Vec<String> = Vec::new();
    let mut per_provider: Vec<Value> = Vec::new();
    for entry in &opencode {
        let base = entry
            .config
            .base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_string();
        if seen.contains(&base) {
            continue;
        }
        seen.push(base.clone());
        let status = if probe {
            crate::provider_opencode::probe_status_capped(&entry.config, 2_000)
        } else {
            crate::provider_opencode::cached_status(&base)
                .unwrap_or_else(|| json!({"configured": entry.configured}))
        };
        let mut item = status;
        item["id"] = json!(entry.id);
        per_provider.push(item);
    }
    let configured = opencode.iter().any(|entry| entry.configured);
    let reachable = per_provider
        .iter()
        .any(|item| item.get("reachable").and_then(Value::as_bool) == Some(true));
    let mut result = json!({
        "configured": configured,
        "providers": per_provider,
    });
    if probe
        || per_provider
            .iter()
            .any(|item| item.get("reachable").is_some())
    {
        result["reachable"] = json!(reachable);
    }
    if per_provider.len() == 1 {
        if let Some(version) = per_provider[0].get("version") {
            result["version"] = version.clone();
        }
        if let Some(reachable) = per_provider[0].get("reachable") {
            result["reachable"] = reachable.clone();
        }
    }
    Some(result)
}

/// Full sanitized status. `user = Some(..)` filters models by `allowedUsers`
/// (the `/api/me` rule); `None` lists every model (admin/doctor).
pub fn status_json(registry: &ModelRegistry, user: Option<&str>, probe: bool) -> Value {
    let entries = match user {
        Some(user) => registry.snapshots_for_user(user),
        None => registry.snapshots(),
    };
    let mut body = json!({
        "models": entries.iter().map(model_item).collect::<Vec<_>>(),
    });
    if let Some(decision) = registry.decision_snapshot() {
        body["decision"] = decision_item(&decision);
    }
    if let Some(opencode) = opencode_status(&entries, probe) {
        body["opencode"] = opencode;
    }
    body
}

/// Single-model sanitized item (admin key set/clear responses).
pub fn model_status(registry: &ModelRegistry, model_id: &str) -> Option<Value> {
    registry
        .snapshots()
        .iter()
        .find(|entry| entry.id == model_id)
        .map(model_item)
}
