//! Strict, versioned session selection requests shared by create, PATCH,
//! fork and future clients. Choices are intent; the live catalog and hard
//! cap are resolved again at every provider offer and actual dispatch.
use crate::db::Store;
use crate::runtime_capability::{
    CapabilityId, CapabilityMetadata, SessionCapabilityState, SessionSelection, CAPABILITY_VERSION,
    MAX_SELECTION,
};
use crate::runtime_capability_catalog::{active_skills, validate_workspace_root};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug)]
pub enum SelectionError {
    Bad(String),
    Conflict,
    Internal,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Choices {
    version: u32,
    workspace_root: Option<String>,
    #[serde(default)]
    activate: Vec<CapabilityId>,
    #[serde(default)]
    suppress: Vec<CapabilityId>,
    expected_revision: Option<i64>,
}

pub struct PreparedSelection {
    pub expected: Option<i64>,
    pub selection: SessionSelection,
    pub changed: bool,
}

fn parse(input: &Value) -> Result<Choices, SelectionError> {
    let choice: Choices = serde_json::from_value(input.clone())
        .map_err(|_| SelectionError::Bad("invalid capability selection".into()))?;
    if choice.version != CAPABILITY_VERSION {
        return Err(SelectionError::Bad(
            "unsupported capability selection version".into(),
        ));
    }
    if choice.activate.len().saturating_add(choice.suppress.len()) > MAX_SELECTION {
        return Err(SelectionError::Bad("too many capability choices".into()));
    }
    if choice
        .expected_revision
        .is_some_and(|revision| revision <= 0)
    {
        return Err(SelectionError::Bad("invalid capability revision".into()));
    }
    Ok(choice)
}

fn apply(
    store: &Store,
    sandbox: &crate::sandbox::Sandbox,
    owner: &str,
    catalog: &[CapabilityMetadata],
    mut selection: SessionSelection,
    choice: Choices,
) -> Result<SessionSelection, SelectionError> {
    let activated: BTreeSet<_> = choice.activate.into_iter().collect();
    let suppressed: BTreeSet<_> = choice.suppress.into_iter().collect();
    if activated.iter().any(|id| suppressed.contains(id)) {
        return Err(SelectionError::Bad(
            "a capability cannot be both activated and suppressed".into(),
        ));
    }
    let allowed: BTreeSet<_> = catalog.iter().map(|item| &item.id).collect();
    for id in activated {
        if !allowed.contains(&id) {
            return Err(SelectionError::Bad("capability is not available".into()));
        }
        if !selection.active(&id) {
            selection.overrides.insert(id, true);
        }
    }
    for id in suppressed {
        // A previously selected but now revoked reference can always be
        // narrowed. Guessed foreign or unknown IDs remain indistinguishable.
        let remembered = selection.initial_active.contains(&id)
            || selection.initial_advertised.contains(&id)
            || selection.overrides.contains_key(&id);
        if !allowed.contains(&id) && !remembered {
            return Err(SelectionError::Bad("capability is not available".into()));
        }
        if selection.active(&id) || selection.advertised(&id) {
            selection.overrides.insert(id, false);
        }
    }
    selection.validate().map_err(SelectionError::Bad)?;
    validate_workspace_root(sandbox, owner, &selection).map_err(SelectionError::Bad)?;
    active_skills(store, owner, catalog, &selection).map_err(|error| {
        if error == "active skill instruction budget exceeded" {
            SelectionError::Bad(error)
        } else {
            SelectionError::Internal
        }
    })?;
    Ok(selection)
}

pub fn prepare_create(
    store: &Store,
    sandbox: &crate::sandbox::Sandbox,
    owner: &str,
    catalog: &[CapabilityMetadata],
    input: &Value,
) -> Result<PreparedSelection, SelectionError> {
    crate::capability_store::require_capability_crypto(store.crypto())
        .map_err(SelectionError::Bad)?;
    let choice = parse(input)?;
    if input.get("expectedRevision").is_some() {
        return Err(SelectionError::Bad(
            "expectedRevision is only used for an existing session".into(),
        ));
    }
    let root = choice
        .workspace_root
        .as_deref()
        .ok_or_else(|| SelectionError::Bad("workspaceRoot is required".into()))?;
    let selection = SessionSelection::from_catalog(catalog, root).map_err(SelectionError::Bad)?;
    Ok(PreparedSelection {
        expected: None,
        selection: apply(store, sandbox, owner, catalog, selection, choice)?,
        changed: true,
    })
}

pub fn prepare_patch(
    store: &Store,
    sandbox: &crate::sandbox::Sandbox,
    owner: &str,
    catalog: &[CapabilityMetadata],
    current: Option<&SessionCapabilityState>,
    input: &Value,
) -> Result<PreparedSelection, SelectionError> {
    crate::capability_store::require_capability_crypto(store.crypto())
        .map_err(SelectionError::Bad)?;
    let choice = parse(input)?;
    if input.get("expectedRevision").is_none() {
        return Err(SelectionError::Bad(
            "expectedRevision is required (null initializes a legacy session)".into(),
        ));
    }
    if current.map(|state| state.revision) != choice.expected_revision {
        return Err(SelectionError::Conflict);
    }
    let mut selection = if let Some(current) = current {
        current.selection.clone()
    } else {
        let root = choice
            .workspace_root
            .as_deref()
            .ok_or_else(|| SelectionError::Bad("workspaceRoot is required".into()))?;
        SessionSelection::from_catalog(catalog, root).map_err(SelectionError::Bad)?
    };
    if let Some(root) = choice.workspace_root.as_ref() {
        selection.workspace_root = root.clone();
    }
    let expected = choice.expected_revision;
    let selection = apply(store, sandbox, owner, catalog, selection, choice)?;
    let changed = current.is_none_or(|old| old.selection != selection);
    Ok(PreparedSelection {
        expected,
        selection,
        changed,
    })
}

/// A fork gets independent currently authorized references, never the source
/// session's mutable selection, run pin, or a remembered dispatch lease.
pub fn fork_selection(
    state: &SessionCapabilityState,
    catalog: &[CapabilityMetadata],
) -> SessionSelection {
    let allowed: BTreeSet<_> = catalog.iter().map(|item| &item.id).collect();
    let mut selection = state.selection.clone();
    selection.initial_active.retain(|id| allowed.contains(id));
    selection
        .initial_advertised
        .retain(|id| allowed.contains(id));
    selection.overrides.retain(|id, _| allowed.contains(id));
    selection
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::Crypto, runtime_capability::Exposure};
    use serde_json::json;

    #[test]
    fn runtime_capability_selection_api_validates_explicit_scope_suppression_and_revision() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-selection-api-"));
        std::fs::create_dir(&path).unwrap();
        let config = crate::config::validate_config(
            &json!({
                "secret":"0123456789abcdef0123456789abcdef","db":path.join("state.db"),
                "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"}],
                "provider":{"type":"none"},
                "sandbox":{"runtime":"local","dataDir":path.join("sandboxes"),"uidBase":33017}
            }),
            "runtime-selection-api",
        )
        .unwrap();
        let sandbox =
            crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap();
        let store = Store::open_with_crypto(&config.db, Crypto::new([13; 32])).unwrap();
        let skill = store
            .save_runtime_skill(
                "alice",
                None,
                "---\nname: visible\ndescription: Visible skill\n---\nInstructions.\n",
                Exposure::Advertised,
            )
            .unwrap()
            .unwrap();
        let catalog = store.runtime_skill_catalog("alice").unwrap();
        let create = |value: &Value| prepare_create(&store, &sandbox, "alice", &catalog, value);
        assert!(create(&json!({"version":1})).is_err());
        assert!(create(&json!({"version":1,"workspaceRoot":"../"})).is_err());
        assert!(create(&json!({"version":2,"workspaceRoot":"."})).is_err());
        assert!(
            create(&json!({"version":1,"workspaceRoot":".","activate":["skill:unknown"]})).is_err()
        );
        assert!(create(
            &json!({"version":1,"workspaceRoot":".","activate":[skill.id],"suppress":[skill.id]})
        )
        .is_err());
        assert!(create(&json!({"version":1,"workspaceRoot":".","expectedRevision":null})).is_err());
        let default = create(&json!({"version":1,"workspaceRoot":"."})).unwrap();
        assert!(default.selection.advertised(&skill.id));
        let hidden =
            create(&json!({"version":1,"workspaceRoot":".","suppress":[skill.id]})).unwrap();
        assert!(!hidden.selection.advertised(&skill.id));
        assert!(!hidden.selection.active(&skill.id));
        let session = store
            .create_agent_session_with_selection(
                "alice",
                "api",
                "general",
                None,
                None,
                None,
                None,
                Some(&hidden.selection),
            )
            .unwrap();
        let state = store
            .session_capability_state(&session.id, "alice")
            .unwrap()
            .unwrap();
        let patch =
            |value: &Value| prepare_patch(&store, &sandbox, "alice", &catalog, Some(&state), value);
        assert!(patch(&json!({"version":1})).is_err());
        assert!(matches!(
            patch(&json!({"version":1,"expectedRevision":null})),
            Err(SelectionError::Conflict)
        ));
        assert!(matches!(
            patch(&json!({"version":1,"expectedRevision":2})),
            Err(SelectionError::Conflict)
        ));
        let same = patch(&json!({"version":1,"expectedRevision":1,"suppress":[skill.id]})).unwrap();
        assert!(!same.changed);
        let activated =
            patch(&json!({"version":1,"expectedRevision":1,"activate":[skill.id]})).unwrap();
        assert!(activated.changed);
        assert!(activated.selection.active(&skill.id));
        assert!(prepare_patch(
            &store,
            &sandbox,
            "alice",
            &catalog,
            None,
            &json!({"version":1,"expectedRevision":null,"workspaceRoot":"."})
        )
        .is_ok());
        let forked = fork_selection(&state, &[]);
        assert!(forked.overrides.is_empty() && forked.initial_advertised.is_empty());
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
