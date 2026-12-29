//! Explicit owner registry management, separate from model discovery.
use super::{bad, catalog, internal, provider_supported};
use crate::http::{App, HttpError};
use crate::runtime_capability::{
    CapabilityId, CapabilityKind, CapabilityMetadata, Exposure, SkillDocument, CAPABILITY_VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn registry_catalog(app: &App, owner: &str) -> Result<Vec<CapabilityMetadata>, HttpError> {
    let mut union = BTreeMap::new();
    for spec in crate::agents::AGENTS.iter() {
        for item in catalog(app, owner, spec.id, None)? {
            if spec.id != "plan" || !union.contains_key(&item.id) {
                union.insert(item.id.clone(), item);
            }
        }
    }
    Ok(union.into_values().collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SkillCreate {
    source: String,
    exposure: Exposure,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SkillPatch {
    source: String,
    exposure: Exposure,
    expected_revision: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Revision {
    expected_revision: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct McpDefault {
    id: CapabilityId,
    expected_exposure: Option<Exposure>,
    exposure: Exposure,
}
fn write_error(error: String) -> HttpError {
    if error == "too many runtime skills" || error == "too many MCP exposure preferences" {
        bad(error)
    } else {
        internal(error)
    }
}
fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, HttpError> {
    serde_json::from_value(value.clone()).map_err(|_| bad("invalid capability request"))
}

fn current_skill(
    app: &App,
    owner: &str,
    id: &CapabilityId,
) -> Result<CapabilityMetadata, HttpError> {
    app.store
        .runtime_skill_catalog(owner)
        .map_err(internal)?
        .into_iter()
        .find(|item| item.id == *id)
        .ok_or_else(|| HttpError::new(404, "Not found"))
}

fn registry_changed(app: &App, owner: &str, kind: &str, ip: Option<&str>) {
    app.store
        .audit_best_effort(owner, "capability.registry.changed", kind, ip);
    app.events
        .publish(owner, "capability.registry.changed", json!({"kind":kind}));
}

pub(super) fn handle_registry(
    app: &App,
    path: &str,
    method: &str,
    owner: &str,
    body: &Value,
    ip: Option<&str>,
) -> Result<(u16, Value), HttpError> {
    if path == "/api/capabilities" && method == "GET" {
        let encryption = app.store.crypto().enabled();
        let models:Vec<_>=app.models.ids_for_user(owner).iter().map(|id|json!({"id":id,"supported":encryption&&provider_supported(app,owner,Some(id))})).collect();
        let items: Vec<_> = if encryption {
            let defaults = app.store.mcp_capability_defaults(owner).map_err(internal)?;
            registry_catalog(app, owner)?
                .iter()
                .map(|item| json!({"metadata":item,"defaultOverride":defaults.get(&item.id)}))
                .collect()
        } else {
            Vec::new()
        };
        return Ok((
            200,
            json!({"version":CAPABILITY_VERSION,"nativeOnly":true,"encryption":encryption,"models":models,
            "defaultModelSupported":encryption&&provider_supported(app,owner,None),"catalog":items}),
        ));
    }
    crate::capability_store::require_capability_crypto(app.store.crypto()).map_err(bad)?;
    if path == "/api/capabilities/skills" && method == "POST" {
        let input: SkillCreate = parse(body)?;
        SkillDocument::parse(&input.source).map_err(bad)?;
        let item = app
            .store
            .save_runtime_skill(owner, None, &input.source, input.exposure)
            .map_err(write_error)?
            .ok_or_else(|| HttpError::new(500, "capability was not saved"))?;
        registry_changed(app, owner, "skill", ip);
        return Ok((201, json!(item)));
    }
    if path == "/api/capabilities/mcp-defaults" && method == "PATCH" {
        let input: McpDefault = parse(body)?;
        if body.get("expectedExposure").is_none() {
            return Err(bad(
                "expectedExposure is required (null initializes the default)",
            ));
        }
        if input.id.kind() != CapabilityKind::Mcp {
            return Err(bad("capability is not available"));
        }
        let currently_available = registry_catalog(app, owner)?
            .iter()
            .any(|item| item.id == input.id);
        let known_narrowing = input.exposure == Exposure::OnDemand
            && app
                .store
                .mcp_capability_defaults(owner)
                .map_err(internal)?
                .contains_key(&input.id);
        if !currently_available && !known_narrowing {
            return Err(bad("capability is not available"));
        }
        let changed = input.expected_exposure != Some(input.exposure);
        if !app
            .store
            .set_mcp_capability_default(owner, &input.id, input.expected_exposure, input.exposure)
            .map_err(write_error)?
        {
            return Err(HttpError::tagged(
                409,
                "capability default changed concurrently",
                "CapabilityConflict",
            ));
        }
        if changed {
            registry_changed(app, owner, "mcp", ip);
        }
        return Ok((200, json!({"id":input.id,"exposure":input.exposure})));
    }
    if let Some(segment) = path.strip_prefix("/api/capabilities/skills/") {
        let id = crate::http_path::decode_segment(segment)
            .and_then(|id| CapabilityId::parse(&id).ok())
            .filter(|id| id.kind() == CapabilityKind::Skill)
            .ok_or_else(|| HttpError::new(404, "Not found"))?;
        let current = current_skill(app, owner, &id)?;
        if method == "GET" {
            let instructions = app
                .store
                .runtime_skill_body(owner, &id, current.revision)
                .map_err(internal)?
                .ok_or_else(|| {
                    HttpError::tagged(409, "capability changed concurrently", "CapabilityConflict")
                })?;
            let source = format!(
                "---\nname: {}\ndescription: {}\n---\n{}",
                current.name, current.description, instructions
            );
            return Ok((200, json!({"metadata":current,"source":source})));
        }
        let conflict =
            || HttpError::tagged(409, "capability changed concurrently", "CapabilityConflict");
        if method == "PATCH" {
            let input: SkillPatch = parse(body)?;
            if input.expected_revision <= 0 {
                return Err(bad("invalid capability revision"));
            }
            if input.expected_revision != current.revision {
                return Err(conflict());
            }
            SkillDocument::parse(&input.source).map_err(bad)?;
            let item = app
                .store
                .save_runtime_skill(
                    owner,
                    Some((&id, input.expected_revision)),
                    &input.source,
                    input.exposure,
                )
                .map_err(internal)?
                .ok_or_else(conflict)?;
            if item.revision != current.revision {
                registry_changed(app, owner, "skill", ip);
            }
            return Ok((200, json!(item)));
        }
        if method == "DELETE" {
            let input: Revision = parse(body)?;
            if input.expected_revision <= 0 {
                return Err(bad("invalid capability revision"));
            }
            if input.expected_revision != current.revision {
                return Err(conflict());
            }
            if !app
                .store
                .remove_runtime_skill(owner, &id, input.expected_revision)
                .map_err(internal)?
            {
                return Err(conflict());
            }
            registry_changed(app, owner, "skill", ip);
            return Ok((200, json!({"id":id,"deleted":true})));
        }
    }
    Err(HttpError::new(404, "Not found"))
}
