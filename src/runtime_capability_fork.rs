//! Copy only currently validated independent capability references into an
//! owned fork, inside the existing transcript-copy transaction.
use crate::crypto::Crypto;
use crate::runtime_capability::{CapabilityId, CapabilityKind, SessionSelection};
use rusqlite::{params, Transaction};
use std::collections::BTreeSet;

pub(crate) const FORK_CONFLICT: &str = "runtime capability selection changed concurrently";

pub(crate) fn fork_selection_on(
    tx: &Transaction<'_>,
    crypto: &Crypto,
    owner: &str,
    source_id: &str,
    supplied: Option<(i64, &SessionSelection)>,
    stored_cap: Option<&str>,
) -> Result<Option<SessionSelection>, String> {
    let current = crate::capability_store::read_selection_on(tx, crypto, owner, source_id)?;
    let (Some(current), Some((revision, supplied))) = (current.as_ref(), supplied) else {
        if current.is_none() && supplied.is_none() {
            return Ok(None);
        }
        return Err(FORK_CONFLICT.to_string());
    };
    if revision != current.revision
        || supplied.workspace_root != current.selection.workspace_root
        || !supplied
            .initial_active
            .is_subset(&current.selection.initial_active)
        || !supplied
            .initial_advertised
            .is_subset(&current.selection.initial_advertised)
        || supplied
            .overrides
            .iter()
            .any(|(id, value)| current.selection.overrides.get(id) != Some(value))
    {
        return Err(FORK_CONFLICT.to_string());
    }
    // A concurrent hard-cap narrowing or owner skill deletion between API
    // resolution and this transaction must not introduce a stale reference.
    let cap = stored_cap
        .map(serde_json::from_str::<Vec<String>>)
        .transpose()
        .map_err(|_| "invalid session MCP cap".to_string())?;
    let skills: BTreeSet<String> = {
        let mut statement = tx
            .prepare("SELECT id FROM runtime_skills WHERE username=?1")
            .map_err(|e| e.to_string())?;
        let rows = statement
            .query_map(params![owner], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<BTreeSet<String>, _>>()
            .map_err(|e| e.to_string())?
    };
    let allowed = |id: &CapabilityId| match id.kind() {
        CapabilityKind::Skill => skills.contains(id.as_str()),
        CapabilityKind::Mcp => id.mcp_name().is_some_and(|name| {
            cap.as_ref()
                .is_none_or(|names| names.iter().any(|item| item == name))
        }),
    };
    let mut selection = supplied.clone();
    selection.initial_active.retain(&allowed);
    selection.initial_advertised.retain(&allowed);
    selection.overrides.retain(|id, _| allowed(id));
    selection.validate()?;
    Ok(Some(selection))
}
