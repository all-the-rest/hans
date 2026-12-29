//! Runtime capability commands share the owner's session CAS transaction.
//! No tool definition is exposed until the native step/dispatch gate opts in.
use crate::db::Store;
use crate::runtime_capability::{
    discover, CapabilityId, CapabilityKind, CapabilityMetadata, SessionCapabilityState,
    CAPABILITY_VERSION,
};
use crate::runtime_capability_catalog::active_skills;
use crate::runtime_capability_privacy::{FIND_TOOL, SET_TOOL};
use crate::session_store::{PatchOutcome, SessionPatch};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn definitions(mutable: bool) -> Vec<Value> {
    let mut defs = vec![json!({
        "type":"function",
        "function":{
            "name":FIND_TOOL,
            "description":"Search the current owner/agent-authorized catalog of skills and MCP servers. Search returns small metadata only and never activates or executes anything. Only choices offered on the next step can be used.",
            "parameters":{
                "type":"object",
                "properties":{
                    "query":{"type":"string","maxLength":256},
                    "kind":{"type":"string","enum":["skill","mcp"]}
                },
                "required":["query"],"additionalProperties":false
            }
        }
    })];
    if mutable {
        defs.push(json!({
            "type":"function",
            "function":{
                "name":SET_TOOL,
                "description":"Set selection intent for an authorized discovered capability in this session. Requires the observed revision from find_capabilities. Does not grant rights or run a tool. Changes affect subsequent steps, and revocation also restricts dispatch immediately.",
                "parameters":{
                    "type":"object",
                    "properties":{
                        "id":{"type":"string","maxLength":80},
                        "active":{"type":"boolean"},
                        "expectedRevision":{"type":"integer","minimum":1}
                    },
                    "required":["id","active","expectedRevision"],"additionalProperties":false
                }
            }
        }));
    }
    defs
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindArgs {
    query: String,
    kind: Option<CapabilityKind>,
}

pub fn find(
    state: &SessionCapabilityState,
    catalog: &[CapabilityMetadata],
    args: &Value,
) -> Result<Value, String> {
    let args: FindArgs = serde_json::from_value(args.clone())
        .map_err(|_| "invalid capability search arguments".to_string())?;
    if args.query.len() > 256 {
        return Err("capability search query exceeds 256 bytes".to_string());
    }
    Ok(json!({
        "version": CAPABILITY_VERSION,
        "revision": state.revision,
        "matches": discover(catalog, &state.selection, &args.query, args.kind),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SetArgs {
    id: CapabilityId,
    active: bool,
    expected_revision: i64,
}

/// Stale and unknown choices never disclose another owner's metadata. The
/// live catalog is already owner, agent, policy and cap scoped. Recheck
/// existence and permission again before every provider offer and dispatch;
/// there is deliberately no authorization stored in the activation row.
#[allow(clippy::too_many_arguments)]
pub fn set(
    store: &Store,
    owner: &str,
    session_id: &str,
    state: &SessionCapabilityState,
    catalog: &[CapabilityMetadata],
    args: &Value,
    mutable: bool,
    expected_cap: Option<Option<&[String]>>,
) -> Result<Value, String> {
    if !mutable {
        return Err("capability changes are not available in this run".to_string());
    }
    let args: SetArgs = serde_json::from_value(args.clone())
        .map_err(|_| "invalid capability selection arguments".to_string())?;
    if state.revision != args.expected_revision {
        return Err("capability revision changed; discover again".to_string());
    }
    if !catalog.iter().any(|item| item.id == args.id) {
        return Err("capability is not available".to_string());
    }
    let mut selection = state.selection.clone();
    if selection.active(&args.id) != args.active || (!args.active && selection.advertised(&args.id))
    {
        selection.overrides.insert(args.id.clone(), args.active);
    }
    selection.validate()?;
    // Refuse to persist a selection which currently exceeds the known skill
    // budget. The resolver also applies the same live limit after updates.
    active_skills(store, owner, catalog, &selection)?;
    match store.patch_session_guarded(
        session_id,
        owner,
        SessionPatch::default(),
        Some((Some(args.expected_revision), &selection)),
        crate::session_store::CapabilityPatchGuard {
            expected_mcp_servers: expected_cap,
            ..Default::default()
        },
    )? {
        PatchOutcome::Updated => {}
        PatchOutcome::Missing => return Err("session is not available".to_string()),
        PatchOutcome::McpConflict => {
            return Err("capability revision changed; discover again".to_string())
        }
    }
    let state = store
        .session_capability_state(session_id, owner)?
        .ok_or_else(|| "session is not available".to_string())?;
    Ok(json!({
        "version": CAPABILITY_VERSION,
        "revision": state.revision,
        "id": args.id,
        "active": state.selection.active(&args.id),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_capability::{Exposure, SessionSelection};
    use crate::runtime_capability_catalog::authorized_catalog;

    #[test]
    fn search_is_bounded_and_choices_require_fresh_owner_selection() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-capcommands-"));
        std::fs::create_dir(&path).unwrap();
        let store =
            Store::open_with_crypto(&path.join("state.db"), crate::crypto::Crypto::new([7; 32]))
                .unwrap();
        let manager = crate::mcp::McpManager::empty();
        let source = "---\nname: build\ndescription: Build instructions\n---\nPrivate body.\n";
        let a = store
            .save_runtime_skill("alice", None, source, Exposure::OnDemand)
            .unwrap()
            .unwrap();
        let b = store
            .save_runtime_skill("bob", None, source, Exposure::OnDemand)
            .unwrap()
            .unwrap();
        let catalog =
            || authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
        let selection = SessionSelection::from_catalog(&catalog(), ".").unwrap();
        let session = store
            .create_agent_session_with_selection(
                "alice",
                "project",
                "general",
                None,
                None,
                None,
                None,
                Some(&selection),
            )
            .unwrap();
        let state = || {
            store
                .session_capability_state(&session.id, "alice")
                .unwrap()
                .unwrap()
        };
        let initial = state();
        let hit = find(&initial, &catalog(), &json!({"query":"build"})).unwrap();
        assert_eq!(hit["matches"].as_array().unwrap().len(), 1);
        assert_eq!(hit["matches"][0]["id"], json!(a.id));
        assert_eq!(hit["matches"][0]["active"], false);
        assert!(!hit.to_string().contains("Private body"));
        assert!(!hit.to_string().contains(b.id.as_str()));
        assert!(
            find(&initial, &catalog(), &json!({"query":"build","kind":"mcp"})).unwrap()["matches"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(state(), initial);
        let action = |id: &CapabilityId, active: bool, revision| json!({"id":id,"active":active,"expectedRevision":revision});
        let update = |s: &SessionCapabilityState, args: &Value, mutable| {
            set(
                &store,
                "alice",
                &session.id,
                s,
                &catalog(),
                args,
                mutable,
                None,
            )
        };
        assert!(update(&initial, &action(&a.id, true, initial.revision), false).is_err());
        assert!(update(&initial, &action(&b.id, true, initial.revision), true).is_err());
        assert!(update(&initial, &action(&a.id, true, initial.revision - 1), true).is_err());
        let enabled = update(&initial, &action(&a.id, true, initial.revision), true).unwrap();
        let active = state();
        assert!(active.selection.active(&a.id));
        assert_eq!(enabled["revision"], active.revision);
        assert_eq!(active.revision, initial.revision + 1);
        assert!(
            update(&initial, &action(&a.id, false, initial.revision), true).is_err(),
            "transaction protects stale state read"
        );
        update(&active, &action(&a.id, true, active.revision), true).unwrap();
        assert_eq!(state(), active, "idempotence");
        update(&active, &action(&a.id, false, active.revision), true).unwrap();
        let disabled = state();
        assert!(!disabled.selection.active(&a.id));
        store
            .remove_runtime_skill("alice", &a.id, a.revision)
            .unwrap();
        assert!(
            update(&disabled, &action(&a.id, true, disabled.revision), true).is_err(),
            "revoked"
        );
        assert!(store
            .session_capability_state(&session.id, "bob")
            .unwrap()
            .is_none());
        assert_eq!(definitions(false).len(), 1);
        assert_eq!(definitions(true).len(), 2);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
