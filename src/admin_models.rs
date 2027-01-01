//! Admin-only configuration of an existing configured installation default.
use crate::admin_providers::{config_write_guard, is_admin, write_config_atomic};
use crate::config::{read_config_value, validate_config};
use crate::http::{json_response, send_rate_limited, App, HttpError, Request};
use serde_json::{json, Value};
use std::net::TcpStream;

fn problem(
    stream: &mut TcpStream,
    status: u16,
    message: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    json_response(
        stream,
        status,
        &json!({"_tag": crate::http_io::tag_for_status(status), "message": message}),
        cookie,
    )
}

/// The explicitly configured models array is the sole mutable field. A
/// providers-only catalogue can be represented as explicit equivalent rows.
fn change_default(root: &mut Value, id: &str) -> Result<(), ()> {
    if root.get("models").is_none() {
        if root.get("providers").is_none() || root.get("provider").is_some() {
            return Err(());
        }
        let parsed = crate::provider_config::parse_models_config(root).map_err(|_| ())?;
        let rows: Vec<Value> = parsed
            .entries
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id, "provider": entry.provider_name, "default": entry.id == id
                })
            })
            .collect();
        root.as_object_mut()
            .ok_or(())?
            .insert("models".into(), json!(rows));
    }
    let rows = root
        .get_mut("models")
        .and_then(Value::as_array_mut)
        .ok_or(())?;
    if rows
        .iter()
        .filter(|row| row.get("id").and_then(Value::as_str) == Some(id))
        .count()
        != 1
    {
        return Err(());
    }
    for row in rows {
        let selected = row.get("id").and_then(Value::as_str) == Some(id);
        row.as_object_mut()
            .ok_or(())?
            .insert("default".into(), json!(selected));
    }
    Ok(())
}

fn requested_id(body: &Value) -> Option<&str> {
    let object = body.as_object()?;
    if object.len() != 1 {
        return None;
    }
    let id = object.get("modelId")?.as_str()?;
    if id.is_empty() || id.len() > 512 || id.chars().any(char::is_control) {
        return None;
    }
    Some(id)
}

pub(crate) fn handle(
    app: &App,
    request: &Request,
    stream: &mut TcpStream,
    username: &str,
    cookie: Option<&str>,
    ip: Option<&str>,
) -> Result<(), HttpError> {
    if !is_admin(&app.config, username) {
        return problem(stream, 403, "admin role required", cookie);
    }
    if request.method == "GET" {
        return json_response(
            stream,
            200,
            &json!({"modelId": app.models.installation_default_id()}),
            cookie,
        );
    }
    if request.method != "PUT" {
        return problem(stream, 405, "method not allowed", cookie);
    }
    if let Err(retry_after_ms) = app.limiter.check(
        &format!("model_default:{username}"),
        10,
        60_000,
        crate::db::now_ms().max(0) as u64,
    ) {
        return send_rate_limited(stream, retry_after_ms, cookie);
    }
    let body = request.json()?;
    let Some(id) = requested_id(&body) else {
        return problem(stream, 400, "invalid modelId", cookie);
    };
    let _guard = config_write_guard();
    if !is_admin(&app.config, username) {
        return problem(stream, 403, "admin role required", cookie);
    }
    let eligible = app
        .models
        .snapshots_for_user(username)
        .iter()
        .any(|model| model.id == id && model.configured);
    if !eligible {
        return problem(stream, 400, "model is unavailable", cookie);
    }
    let Some(path) = app.config.config_path.as_deref() else {
        return problem(stream, 409, "runtime configuration is unavailable", cookie);
    };
    let Ok(mut root) = read_config_value(path) else {
        return problem(stream, 409, "runtime configuration is unavailable", cookie);
    };
    if !app.config_store.matches_raw(&root) {
        return problem(
            stream,
            409,
            "configuration changed; reload before editing",
            cookie,
        );
    }
    if app.models.installation_default_id().as_deref() == Some(id) {
        return json_response(stream, 200, &json!({"modelId": id}), cookie);
    }
    if change_default(&mut root, id).is_err()
        || validate_config(&root, &path.display().to_string()).is_err()
    {
        return problem(stream, 409, "configuration could not be updated", cookie);
    }
    if write_config_atomic(path, &root).is_err() {
        return problem(stream, 500, "configuration could not be written", cookie);
    }
    app.config_store.record_written(root);
    app.models.select_installation_default(id);
    app.store
        .audit_best_effort(username, "model.default_set", id, ip);
    json_response(stream, 200, &json!({"modelId": id}), cookie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_only_default_flags_and_preserves_unrelated_fields() {
        let mut raw = json!({"models": [{"id":"a","default":true,"label":"A"},{"id":"b","model":"external"}],"operatorNote":"keep"});
        change_default(&mut raw, "b").unwrap();
        assert_eq!(
            raw,
            json!({"models": [{"id":"a","default":false,"label":"A"},{"id":"b","model":"external","default":true}],"operatorNote":"keep"})
        );
        assert!(change_default(&mut raw, "missing").is_err());
    }

    #[test]
    fn materializes_equivalent_provider_only_catalogue() {
        let mut raw = json!({"providers":{"a":{"type":"fake"},"b":{"type":"fake"}}});
        let before = crate::provider_config::parse_models_config(&raw).unwrap();
        change_default(&mut raw, "b").unwrap();
        let after = crate::provider_config::parse_models_config(&raw).unwrap();
        assert_eq!(
            before
                .entries
                .iter()
                .map(|m| (&m.id, &m.provider_name))
                .collect::<Vec<_>>(),
            after
                .entries
                .iter()
                .map(|m| (&m.id, &m.provider_name))
                .collect::<Vec<_>>()
        );
        assert_eq!(after.entries.iter().find(|m| m.is_default).unwrap().id, "b");
    }

    #[test]
    fn strict_model_selection() {
        assert_eq!(requested_id(&json!({"modelId":"a"})), Some("a"));
        let unicode = "é".repeat(128);
        let body = json!({"modelId": unicode});
        assert_eq!(requested_id(&body), body["modelId"].as_str());
        for raw in [
            json!({}),
            json!({"modelId":""}),
            json!({"modelId":"a","extra":true}),
            json!({"modelId":1}),
        ] {
            assert_eq!(requested_id(&raw), None);
        }
    }
}
