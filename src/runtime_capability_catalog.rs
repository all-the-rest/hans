//! Pure selection plus live authorized metadata for the native runtime.
//! This is an upper bound on the next offer, not a dispatch allowlist.
use crate::db::Store;
use crate::mcp::McpManager;
use crate::runtime_capability::{
    CapabilityId, CapabilityKind, CapabilityMetadata, SessionSelection,
};

pub const MAX_ACTIVE_SKILL_BYTES: usize = 128 * 1024;

/// Validate an explicit project root against the owner's private workspace.
/// A logical root is not permission: any later source read must still use
/// the sandbox and revalidate the path. Reject aliases so source IDs have
/// one canonical relative spelling.
pub fn validate_workspace_root(
    sandbox: &crate::sandbox::Sandbox,
    owner: &str,
    selection: &SessionSelection,
) -> Result<(), String> {
    selection.validate()?;
    let dirs = sandbox
        .prepare_instruction_workspace(owner)
        .map_err(|_| "owner workspace unavailable".to_string())?;
    let candidate = sandbox
        .host_path(owner, &selection.workspace_root)
        .map_err(|_| "invalid workspace root".to_string())?;
    check_root(&dirs.workspace, &candidate, &selection.workspace_root)
}

fn check_root(
    workspace: &std::path::Path,
    candidate: &std::path::Path,
    selected: &str,
) -> Result<(), String> {
    let invalid =
        || "workspace root is not a canonical directory inside the owner workspace".to_string();
    let workspace = workspace.canonicalize().map_err(|_| invalid())?;
    let candidate = candidate.canonicalize().map_err(|_| invalid())?;
    let relative = candidate.strip_prefix(&workspace).map_err(|_| invalid())?;
    let matches = if selected == "." {
        relative.as_os_str().is_empty()
    } else {
        relative == std::path::Path::new(selected)
    };
    if !matches || !candidate.is_dir() {
        return Err(invalid());
    }
    Ok(())
}

pub fn authorized_catalog(
    store: &Store,
    manager: &McpManager,
    agent: &str,
    owner: &str,
    permissions: &[String],
    hard_cap: Option<&[String]>,
) -> Result<Vec<CapabilityMetadata>, String> {
    let defaults = store.mcp_capability_defaults(owner)?;
    let mut catalog = store.runtime_skill_catalog(owner)?;
    catalog.extend(manager.capability_catalog(agent, owner, permissions, hard_cap, &defaults));
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// This subset is derived only from currently authorized IDs. The manager
/// still enforces the hard session cap, role, agent and tool review.
pub fn active_mcp_names(
    catalog: &[CapabilityMetadata],
    selection: &SessionSelection,
) -> Vec<String> {
    let mut names: Vec<_> = catalog
        .iter()
        .filter(|item| item.id.kind() == CapabilityKind::Mcp && selection.active(&item.id))
        .map(|item| item.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveSkill {
    pub id: CapabilityId,
    pub revision: i64,
    pub instructions: String,
}

pub fn active_skills(
    store: &Store,
    owner: &str,
    catalog: &[CapabilityMetadata],
    selection: &SessionSelection,
) -> Result<Vec<ActiveSkill>, String> {
    let mut out = Vec::new();
    let mut size = 0usize;
    for item in catalog
        .iter()
        .filter(|item| item.id.kind() == CapabilityKind::Skill && selection.active(&item.id))
    {
        // If a concurrent edit removed/replaced a revision, don't deliver
        // stale content. Resolve the new record at the next ordinary step.
        let Some(instructions) = store.runtime_skill_body(owner, &item.id, item.revision)? else {
            continue;
        };
        size = size.saturating_add(instructions.len());
        if size > MAX_ACTIVE_SKILL_BYTES {
            return Err("active skill instruction budget exceeded".to_string());
        }
        out.push(ActiveSkill {
            id: item.id.clone(),
            revision: item.revision,
            instructions,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

pub fn advertised_metadata<'a>(
    catalog: &'a [CapabilityMetadata],
    selection: &SessionSelection,
) -> Vec<&'a CapabilityMetadata> {
    catalog
        .iter()
        .filter(|item| selection.advertised(&item.id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_capability::Exposure;

    #[test]
    fn current_visible_selection_is_bounded_and_revocation_wins() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-visible-"));
        std::fs::create_dir(&path).unwrap();
        let store =
            Store::open_with_crypto(&path.join("state.db"), crate::crypto::Crypto::new([7; 32]))
                .unwrap();
        let manager = McpManager::empty();
        let source = "---\nname: visible\ndescription: Visible skill\n---\nActive body.\n";
        let active = store
            .save_runtime_skill("alice", None, source, Exposure::Active)
            .unwrap()
            .unwrap();
        let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
        let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
        let initial = active_skills(&store, "alice", &catalog, &selection).unwrap();
        assert_eq!(initial.len(), 1);
        for id in 0..100 {
            let hidden = format!(
                "---\nname: hidden{id}\ndescription: Hidden skill\n---\nHidden body #{id}.\n"
            );
            store
                .save_runtime_skill("alice", None, &hidden, Exposure::OnDemand)
                .unwrap()
                .unwrap();
        }
        let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
        assert_eq!(catalog.len(), 101);
        assert!(advertised_metadata(&catalog, &selection).is_empty());
        assert_eq!(
            active_skills(&store, "alice", &catalog, &selection).unwrap(),
            initial
        );
        assert!(active_skills(&store, "bob", &catalog, &selection)
            .unwrap()
            .is_empty());
        let revised = store
            .save_runtime_skill(
                "alice",
                Some((&active.id, active.revision)),
                &source.replace("Active body", "New body"),
                Exposure::Active,
            )
            .unwrap()
            .unwrap();
        assert!(active_skills(&store, "alice", &catalog, &selection)
            .unwrap()
            .is_empty());
        let catalog = authorized_catalog(&store, &manager, "general", "alice", &[], None).unwrap();
        let new = active_skills(&store, "alice", &catalog, &selection).unwrap();
        assert_eq!(new.len(), 1);
        assert!(new[0].instructions.contains("New body"));
        assert!(store
            .remove_runtime_skill("alice", &revised.id, revised.revision)
            .unwrap());
        assert!(active_skills(&store, "alice", &catalog, &selection)
            .unwrap()
            .is_empty());
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn canonical_root_guard_rejects_symlink_alias_and_escape() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-root-"));
        let root = path.join("owner");
        let project = root.join("project");
        let foreign = path.join("foreign");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        std::os::unix::fs::symlink(&foreign, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(&project, root.join("alias")).unwrap();
        assert!(check_root(&root, &root, ".").is_ok());
        assert!(check_root(&root, &project, "project").is_ok());
        assert!(check_root(&root, &root.join("escape"), "escape").is_err());
        assert!(check_root(&root, &root.join("alias"), "alias").is_err());
        std::fs::remove_dir_all(path).unwrap();
    }
}
