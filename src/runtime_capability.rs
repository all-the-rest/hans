//! Typed metadata and selection for runtime capabilities (#174, foundation).
//! This module does not grant tool authority or execute skill content. The
//! catalog supplied to resolution must already be filtered by live policy.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SELECTION: usize = 128;
pub const MAX_SKILLS: usize = 128;
pub const MAX_SKILL_BYTES: usize = 32 * 1024;
pub const MAX_DESCRIPTION_BYTES: usize = 512;
pub const CAPABILITY_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct CapabilityId(String);

impl CapabilityId {
    pub fn parse(value: &str) -> Result<Self, String> {
        let name = value
            .strip_prefix("skill:")
            .or_else(|| value.strip_prefix("mcp:operator:"))
            .or_else(|| value.strip_prefix("mcp:user:"))
            .ok_or_else(|| "invalid capability id".to_string())?;
        if !valid_name(name) {
            return Err("invalid capability id".to_string());
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn mcp_name(&self) -> Option<&str> {
        self.0
            .strip_prefix("mcp:operator:")
            .or_else(|| self.0.strip_prefix("mcp:user:"))
    }

    pub fn kind(&self) -> CapabilityKind {
        if self.0.starts_with("skill:") {
            CapabilityKind::Skill
        } else {
            CapabilityKind::Mcp
        }
    }
}

impl<'de> Deserialize<'de> for CapabilityId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

fn valid_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CapabilityKind {
    Skill,
    Mcp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Exposure {
    OnDemand,
    Advertised,
    Active,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapabilityMetadata {
    pub id: CapabilityId,
    pub name: String,
    pub description: String,
    pub exposure: Exposure,
    pub revision: i64,
}

/// Owner-approved declarative source. No shell, external files, config, or
/// executable frontmatter is interpreted. First-source subset: two required
/// single-line, unquoted fields, `name` and `description`. The user supplies
/// the SKILL.md text explicitly rather than allowing unrestricted file scans.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SkillDocument {
    pub name: String,
    pub description: String,
    pub instructions: String,
}

impl SkillDocument {
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > MAX_SKILL_BYTES
            || source
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err("invalid or oversized SKILL.md".to_string());
        }
        let source = source.replace("\r\n", "\n");
        if source.contains('\r') {
            return Err("invalid SKILL.md line endings".to_string());
        }
        let body = source
            .strip_prefix("---\n")
            .ok_or_else(|| "SKILL.md must start with frontmatter".to_string())?;
        let (header, instructions) = body
            .split_once("\n---\n")
            .ok_or_else(|| "SKILL.md frontmatter must end with ---".to_string())?;
        let (mut name, mut description) = (None, None);
        for line in header.lines() {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| "invalid SKILL.md frontmatter field".to_string())?;
            let value = value.trim();
            match key {
                "name" if name.is_none() && valid_name(value) => name = Some(value.to_string()),
                "description"
                    if description.is_none()
                        && !value.is_empty()
                        && value.len() <= MAX_DESCRIPTION_BYTES
                        && !value.chars().any(char::is_control) =>
                {
                    description = Some(value.to_string());
                }
                _ => return Err("unsupported or invalid SKILL.md frontmatter field".to_string()),
            }
        }
        if instructions.trim().is_empty() {
            return Err("SKILL.md instructions must not be empty".to_string());
        }
        Ok(Self {
            name: name.ok_or_else(|| "SKILL.md name missing".to_string())?,
            description: description.ok_or_else(|| "SKILL.md description missing".to_string())?,
            instructions: instructions.to_string(),
        })
    }
}

/// Durable choices only, never grants. Absence of the row is legacy mode.
/// `root` is a workspace-relative logical path; the sandbox resolver must
/// additionally verify the canonical owner boundary before using it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SessionSelection {
    pub workspace_root: String,
    pub initial_active: BTreeSet<CapabilityId>,
    #[serde(default)]
    pub initial_advertised: BTreeSet<CapabilityId>,
    pub overrides: BTreeMap<CapabilityId, bool>,
}

impl SessionSelection {
    pub fn validate(&self) -> Result<(), String> {
        if self.workspace_root.len() > 1024
            || (self.workspace_root != "."
                && self.workspace_root.split('/').any(|part| {
                    part.is_empty()
                        || matches!(part, "." | "..")
                        || part.contains('\\')
                        || part.contains(':')
                        || part.chars().any(char::is_control)
                }))
        {
            return Err("workspace root must be a canonical relative path".to_string());
        }
        let unique: BTreeSet<_> = self
            .initial_active
            .iter()
            .chain(self.initial_advertised.iter())
            .chain(self.overrides.keys())
            .collect();
        if unique.len() > MAX_SELECTION {
            return Err("too many capability choices".to_string());
        }
        for id in self
            .initial_active
            .iter()
            .chain(self.initial_advertised.iter())
            .chain(self.overrides.keys())
        {
            CapabilityId::parse(id.as_str())?;
        }
        Ok(())
    }

    pub fn from_catalog(
        catalog: &[CapabilityMetadata],
        workspace_root: &str,
    ) -> Result<Self, String> {
        let selection = Self {
            workspace_root: workspace_root.to_string(),
            initial_active: catalog
                .iter()
                .filter(|item| item.exposure == Exposure::Active)
                .map(|item| item.id.clone())
                .collect(),
            initial_advertised: catalog
                .iter()
                .filter(|item| item.exposure == Exposure::Advertised)
                .map(|item| item.id.clone())
                .collect(),
            overrides: BTreeMap::new(),
        };
        selection.validate()?;
        Ok(selection)
    }

    pub fn advertised(&self, id: &CapabilityId) -> bool {
        // Explicit suppression removes automatic metadata as well as an
        // active body/schema; the item remains discoverable under live policy.
        !self.overrides.contains_key(id) && !self.active(id) && self.initial_advertised.contains(id)
    }

    pub fn active(&self, id: &CapabilityId) -> bool {
        self.overrides
            .get(id)
            .copied()
            .unwrap_or_else(|| self.initial_active.contains(id))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCapabilityState {
    pub revision: i64,
    pub selection: SessionSelection,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityHit {
    pub id: CapabilityId,
    pub kind: CapabilityKind,
    pub name: String,
    pub description: String,
    pub active: bool,
}

/// Search a live, owner/agent-authorized catalog without loading bodies or
/// schemas. Sorting makes unchanged snapshots independent of catalog order.
pub fn discover(
    catalog: &[CapabilityMetadata],
    selection: &SessionSelection,
    query: &str,
    kind: Option<CapabilityKind>,
) -> Vec<CapabilityHit> {
    if query.len() > 256 {
        return Vec::new();
    }
    let query = query.trim().to_ascii_lowercase();
    let mut matched: Vec<_> = catalog
        .iter()
        .filter(|item| kind.is_none_or(|kind| item.id.kind() == kind))
        .filter(|item| {
            item.name.to_ascii_lowercase().contains(&query)
                || item.description.to_ascii_lowercase().contains(&query)
                || item.id.as_str().to_ascii_lowercase().contains(&query)
        })
        .collect();
    matched.sort_by(|a, b| a.id.cmp(&b.id));
    matched.dedup_by(|a, b| a.id == b.id);
    matched
        .into_iter()
        .take(20)
        .map(|item| CapabilityHit {
            id: item.id.clone(),
            kind: item.id.kind(),
            name: item.name.clone(),
            description: item.description.clone(),
            active: selection.active(&item.id),
        })
        .collect()
}

/// Select only ids present in the caller's current authorized snapshot.
/// There is deliberately no fallback to a persisted choice for a revoked id.
pub fn active_ids(
    catalog: &[CapabilityMetadata],
    selection: &SessionSelection,
) -> Vec<CapabilityId> {
    catalog
        .iter()
        .filter(|item| selection.active(&item.id))
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
