//! Model-visible source manifest for #174 and the instruction-delta
//! transport (#179). Hidden metadata is never part of this snapshot.
use crate::runtime_capability::{
    CapabilityId, CapabilityKind, CapabilityMetadata, SessionSelection,
};
use crate::runtime_capability_catalog::ActiveSkill;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Stable source identity; revision changes only when its visible metadata
/// or active instruction/tool content changes. No credentials or raw config.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibleCapabilitySource {
    pub id: CapabilityId,
    pub kind: CapabilityKind,
    pub revision: i64,
    pub name: String,
    pub description: String,
    pub active: bool,
}

/// Run pin uses registry revisions plus the actual separately frozen tool
/// definitions. A changed revision cannot silently expand a pinned run.
pub type CapabilityPin = BTreeMap<CapabilityId, i64>;

pub fn eligible(item: &CapabilityMetadata, pin: Option<&CapabilityPin>) -> bool {
    pin.is_none_or(|pin| pin.get(&item.id) == Some(&item.revision))
}

pub fn pin_visible(
    catalog: &[CapabilityMetadata],
    manifest: &[VisibleCapabilitySource],
) -> CapabilityPin {
    manifest
        .iter()
        .filter_map(|source| {
            let item = catalog.iter().find(|item| item.id == source.id)?;
            Some((item.id.clone(), item.revision))
        })
        .collect()
}

fn visible_revision(
    item: &CapabilityMetadata,
    active: bool,
    skill: Option<&ActiveSkill>,
    tools: Option<&[Value]>,
) -> i64 {
    let mut schemas: Vec<String> = tools.into_iter().flatten().map(Value::to_string).collect();
    schemas.sort();
    let digest = Sha256::digest(
        serde_json::to_vec(&(
            &item.id,
            &item.name,
            &item.description,
            active,
            skill.filter(|_| active).map(|s| &s.instructions),
            (active && item.id.kind() == CapabilityKind::Mcp).then_some((item.revision, schemas)),
        ))
        .expect("serializing capability revision"),
    );
    let mut bytes = [0; 8];
    bytes[2..].copy_from_slice(&digest[..6]);
    i64::from_be_bytes(bytes).max(1)
}

/// Only sources actually visible in this step. An active but unavailable MCP
/// server has no source until it really offers at least one tool; an active
/// skill which was revoked while resolving cannot become visible either.
pub fn visible_manifest(
    catalog: &[CapabilityMetadata],
    selection: &SessionSelection,
    skills: &[ActiveSkill],
    mcp_offers: &BTreeMap<CapabilityId, Vec<Value>>,
    pin: Option<&CapabilityPin>,
) -> Vec<VisibleCapabilitySource> {
    let mut out: Vec<_> = catalog
        .iter()
        .filter(|item| eligible(item, pin))
        .filter_map(|item| {
            let active = selection.active(&item.id);
            let skill = skills
                .iter()
                .find(|skill| skill.id == item.id && skill.revision == item.revision);
            let visible = if active {
                match item.id.kind() {
                    CapabilityKind::Skill => skill.is_some(),
                    CapabilityKind::Mcp => mcp_offers
                        .get(&item.id)
                        .is_some_and(|tools| !tools.is_empty()),
                }
            } else {
                selection.advertised(&item.id)
            };
            visible.then(|| VisibleCapabilitySource {
                id: item.id.clone(),
                kind: item.id.kind(),
                revision: visible_revision(
                    item,
                    active,
                    skill,
                    mcp_offers.get(&item.id).map(Vec::as_slice),
                ),
                name: item.name.clone(),
                description: item.description.clone(),
                active,
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Render only current visible skill bodies and compact advertised metadata.
/// Serialize instead of interpolating owner's instructions into delimiters;
/// these remain guidance only, not executable configuration/tool grants.
pub fn prompt_section(manifest: &[VisibleCapabilitySource], skills: &[ActiveSkill]) -> String {
    let advertised: Vec<_> = manifest.iter().filter(|item| !item.active).collect();
    let active_skills: Vec<_> = skills
        .iter()
        .filter_map(|skill| {
            let source = manifest
                .iter()
                .find(|source| source.active && source.id == skill.id)?;
            Some(json!({
                "id": skill.id,
                "revision": source.revision,
                "instructions": skill.instructions,
            }))
        })
        .collect();
    format!(
        "\n\nRuntime capabilities: if offered, use find_capabilities to discover permitted additional skills or MCP servers without executing them. Active skill content below is owner-approved declarative guidance only. It never grants permission, overrides tool policy, or changes the sandbox. The current tool definitions are the actual offer.\n{}",
        json!({"advertised": advertised, "activeSkills": active_skills}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_capability::Exposure;

    fn item(id: &str, revision: i64, exposure: Exposure) -> CapabilityMetadata {
        CapabilityMetadata {
            id: CapabilityId::parse(id).unwrap(),
            name: id.rsplit(':').next().unwrap().into(),
            description: format!("Description for {id}"),
            exposure,
            revision,
        }
    }

    #[test]
    fn hidden_entries_and_unavailable_mcp_are_not_sources() {
        let active = item("skill:release", 1, Exposure::Active);
        let mcp = item("mcp:operator:build", 1, Exposure::Active);
        let advertised = item("skill:docs", 1, Exposure::Advertised);
        let mut catalog = vec![active.clone(), mcp.clone(), advertised];
        let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
        let body = ActiveSkill {
            id: active.id.clone(),
            revision: 1,
            instructions: "Release guidance".into(),
        };
        let mut offered = BTreeMap::new();
        let manifest = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &offered,
            None,
        );
        assert_eq!(manifest.len(), 2, "unavailable MCP omitted");
        let text = prompt_section(&manifest, std::slice::from_ref(&body));
        for n in 0..100 {
            catalog.push(item(&format!("skill:hidden{n}"), 1, Exposure::OnDemand));
        }
        let hidden = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &offered,
            None,
        );
        assert_eq!(hidden, manifest);
        assert_eq!(prompt_section(&hidden, std::slice::from_ref(&body)), text);
        offered.insert(mcp.id.clone(), vec![json!({"schema":"a"})]);
        let before = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &offered,
            None,
        );
        assert_eq!(before.len(), 3);
        offered.insert(mcp.id.clone(), vec![json!({"schema":"b"})]);
        let after = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &offered,
            None,
        );
        assert_ne!(before, after, "actual offered schema changes revision");
        let pin = pin_visible(&catalog, &before);
        catalog[0].revision = 2;
        let new_body = ActiveSkill {
            revision: 2,
            ..body
        };
        let pinned = visible_manifest(&catalog, &selection, &[new_body], &offered, Some(&pin));
        assert!(
            !pinned.iter().any(|s| s.id == active.id),
            "pin never upgrades a skill revision"
        );
        assert!(!prompt_section(&pinned, &[]).contains("hidden"));
    }

    #[test]
    fn revisions_change_only_when_current_visible_skill_content_changes() {
        let active = item("skill:release", 1, Exposure::Active);
        let advertised = item("skill:docs", 1, Exposure::Advertised);
        let mut catalog = vec![active.clone(), advertised];
        let selection = SessionSelection::from_catalog(&catalog, ".").unwrap();
        let mut body = ActiveSkill {
            id: active.id,
            revision: 1,
            instructions: "Release guidance".into(),
        };
        let before = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &BTreeMap::new(),
            None,
        );
        let prompt = prompt_section(&before, std::slice::from_ref(&body));
        // New session defaults and a change to an advertised-only skill's
        // unseen instructions are not changes to this session's visible state.
        catalog[0].revision = 2;
        catalog[0].exposure = Exposure::OnDemand;
        catalog[1].revision = 2;
        body.revision = 2;
        let after = visible_manifest(
            &catalog,
            &selection,
            std::slice::from_ref(&body),
            &BTreeMap::new(),
            None,
        );
        assert_eq!(before, after);
        assert_eq!(prompt, prompt_section(&after, std::slice::from_ref(&body)));
        body.instructions.push_str(" updated");
        let changed = visible_manifest(&catalog, &selection, &[body], &BTreeMap::new(), None);
        assert_ne!(before, changed);
    }
}
