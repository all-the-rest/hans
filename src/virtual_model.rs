//! Definition-only contract for named virtual model choices (#264).
//! This module does not resolve providers, invoke models, access credentials,
//! change budgets, publish catalogue rows, or alter existing session behavior.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_VIRTUAL_MODEL_NODES: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ModelPurpose {
    Chat,
    Decision,
    Embeddings,
}

/// The funding/ownership metadata belongs to the authoritative catalogue;
/// it is not editable input in a virtual model definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingScope {
    Installation,
    Personal,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelNode {
    pub provider_id: String,
    pub model_id: String,
    pub connection_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VirtualModel {
    pub id: String,
    pub name: String,
    pub revision: u64,
    pub purpose: ModelPurpose,
    pub nodes: Vec<ModelNode>,
}

/// Metadata supplied only by the caller's pre-filtered, configured model
/// catalogue. Possessing a ModelNode does not establish access to a model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EligibleModel {
    pub node: ModelNode,
    pub purpose: ModelPurpose,
    pub funding: FundingScope,
    /// A separately verified compatibility identity for embedding models.
    /// Equal dimensions alone do not establish the same embedding space.
    pub embedding_space: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefinitionError {
    InvalidIdentity,
    InvalidName,
    InvalidRevision,
    InvalidNodeCount,
    InvalidNode,
    DuplicateNode,
    UnavailableNode,
    IncompatiblePurpose,
    IncompatibleEmbeddings,
    AmbiguousCatalogue,
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= max && !value.chars().any(char::is_control)
}

/// Validate only the definition and its already-authorized catalogue
/// references. No provider or budget decisions are performed here.
pub fn validate_virtual_model(
    definition: &VirtualModel,
    catalogue: &[EligibleModel],
) -> Result<(), DefinitionError> {
    if definition.id.len() > 100
        || !definition.id.starts_with("chain-")
        || definition.id.len() <= "chain-".len()
        || !definition
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(DefinitionError::InvalidIdentity);
    }
    if !bounded_text(&definition.name, 128) {
        return Err(DefinitionError::InvalidName);
    }
    if definition.revision == 0 {
        return Err(DefinitionError::InvalidRevision);
    }
    if definition.nodes.is_empty() || definition.nodes.len() > MAX_VIRTUAL_MODEL_NODES {
        return Err(DefinitionError::InvalidNodeCount);
    }
    let mut seen = HashSet::new();
    let mut embedding_space: Option<&str> = None;
    for node in &definition.nodes {
        if !bounded_text(&node.provider_id, 100)
            || !bounded_text(&node.model_id, 200)
            || !bounded_text(&node.connection_id, 100)
        {
            return Err(DefinitionError::InvalidNode);
        }
        if !seen.insert(node) {
            return Err(DefinitionError::DuplicateNode);
        }
        let mut matches = catalogue.iter().filter(|candidate| candidate.node == *node);
        let model = matches.next().ok_or(DefinitionError::UnavailableNode)?;
        if matches.next().is_some() {
            return Err(DefinitionError::AmbiguousCatalogue);
        }
        if model.purpose != definition.purpose {
            return Err(DefinitionError::IncompatiblePurpose);
        }
        if definition.purpose == ModelPurpose::Embeddings {
            let space = model
                .embedding_space
                .as_deref()
                .filter(|id| !id.is_empty())
                .ok_or(DefinitionError::IncompatibleEmbeddings)?;
            if embedding_space.is_some_and(|expected| expected != space) {
                return Err(DefinitionError::IncompatibleEmbeddings);
            }
            embedding_space = Some(space);
        }
    }
    Ok(())
}

/// A caller supplies the currently loaded revision and its expected version.
/// The result is a new definition only: no store write, catalogue publication,
/// routing or funding authorization is performed here. The future store must
/// compare-and-swap against the same revision in its own transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevisionError {
    StaleRevision,
    RevisionExhausted,
    NoChange,
    EmbeddingMembershipNeedsVerifiedSpace,
    Definition(DefinitionError),
}

pub fn prepare_virtual_model_revision(
    current: &VirtualModel,
    expected_revision: u64,
    name: String,
    nodes: Vec<ModelNode>,
    catalogue: &[EligibleModel],
) -> Result<VirtualModel, RevisionError> {
    prepare_virtual_model_revision_pinned(current, expected_revision, name, nodes, catalogue, None)
}

/// The optional pin is trusted metadata retrieved from authenticated storage,
/// never supplied by a model-editor request.
pub(crate) fn prepare_virtual_model_revision_pinned(
    current: &VirtualModel,
    expected_revision: u64,
    name: String,
    nodes: Vec<ModelNode>,
    catalogue: &[EligibleModel],
    embedding_pin: Option<&str>,
) -> Result<VirtualModel, RevisionError> {
    if current.revision == 0 || current.revision != expected_revision {
        return Err(RevisionError::StaleRevision);
    }
    let revision = current
        .revision
        .checked_add(1)
        .ok_or(RevisionError::RevisionExhausted)?;
    if current.name == name && current.nodes == nodes {
        return Err(RevisionError::NoChange);
    }
    // Identity and purpose are inherited, not supplied by an editor. The
    // definition is fully revalidated against today's eligible catalogue.
    let next = VirtualModel {
        id: current.id.clone(),
        name,
        revision,
        purpose: current.purpose,
        nodes,
    };
    validate_virtual_model(&next, catalogue).map_err(RevisionError::Definition)?;
    if current.purpose == ModelPurpose::Embeddings {
        if let Some(pin) = embedding_pin {
            if verified_embedding_space(&next, catalogue).map_err(RevisionError::Definition)?
                != Some(pin)
            {
                return Err(RevisionError::Definition(
                    DefinitionError::IncompatibleEmbeddings,
                ));
            }
        } else if current.nodes.len() != next.nodes.len()
            || current.nodes.iter().collect::<HashSet<_>>().len() != current.nodes.len()
            || current.nodes.iter().any(|node| !next.nodes.contains(node))
        {
            return Err(RevisionError::EmbeddingMembershipNeedsVerifiedSpace);
        }
    }
    Ok(next)
}

/// Extract the shared, bounded embedding-space identity only from the
/// supplied pre-filtered catalogue, after complete definition validation.
pub(crate) fn verified_embedding_space<'a>(
    definition: &VirtualModel,
    catalogue: &'a [EligibleModel],
) -> Result<Option<&'a str>, DefinitionError> {
    validate_virtual_model(definition, catalogue)?;
    if definition.purpose != ModelPurpose::Embeddings {
        return Ok(None);
    }
    let first = catalogue
        .iter()
        .find(|entry| entry.node == definition.nodes[0]);
    first
        .and_then(|entry| entry.embedding_space.as_deref())
        .filter(|space| bounded_text(space, 256))
        .map(Some)
        .ok_or(DefinitionError::IncompatibleEmbeddings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(provider: &str, model: &str, connection: &str) -> ModelNode {
        ModelNode {
            provider_id: provider.into(),
            model_id: model.into(),
            connection_id: connection.into(),
        }
    }
    fn eligible(
        node: ModelNode,
        purpose: ModelPurpose,
        funding: FundingScope,
        space: Option<&str>,
    ) -> EligibleModel {
        EligibleModel {
            node,
            purpose,
            funding,
            embedding_space: space.map(str::to_string),
        }
    }
    fn chain(nodes: Vec<ModelNode>, purpose: ModelPurpose) -> VirtualModel {
        VirtualModel {
            id: "chain-everyday".into(),
            name: "Everyday".into(),
            revision: 1,
            purpose,
            nodes,
        }
    }

    #[test]
    fn stable_identity_allows_rename_and_compatible_reorder() {
        let a = node("provider-a", "same-name", "personal-a");
        let b = node("provider-b", "same-name", "host-b");
        let catalogue = [
            eligible(a.clone(), ModelPurpose::Chat, FundingScope::Personal, None),
            eligible(
                b.clone(),
                ModelPurpose::Chat,
                FundingScope::Installation,
                None,
            ),
        ];
        let mut definition = chain(vec![a, b], ModelPurpose::Chat);
        assert_eq!(validate_virtual_model(&definition, &catalogue), Ok(()));
        definition.name = "Renamed".into();
        definition.revision += 1;
        definition.nodes.reverse();
        assert_eq!(definition.id, "chain-everyday");
        assert_eq!(validate_virtual_model(&definition, &catalogue), Ok(()));
    }

    #[test]
    fn rejects_missing_duplicate_or_ambiguous_references_and_other_purpose() {
        let a = node("p", "m", "connection-a");
        let b = node("p", "m", "connection-b");
        let entry = eligible(
            a.clone(),
            ModelPurpose::Decision,
            FundingScope::Personal,
            None,
        );
        let available = [entry.clone()];
        assert_eq!(
            validate_virtual_model(&chain(vec![b], ModelPurpose::Decision), &available),
            Err(DefinitionError::UnavailableNode)
        );
        assert_eq!(
            validate_virtual_model(
                &chain(vec![a.clone(), a.clone()], ModelPurpose::Decision),
                &available
            ),
            Err(DefinitionError::DuplicateNode)
        );
        assert_eq!(
            validate_virtual_model(&chain(vec![a.clone()], ModelPurpose::Chat), &available),
            Err(DefinitionError::IncompatiblePurpose)
        );
        assert_eq!(
            validate_virtual_model(
                &chain(vec![a], ModelPurpose::Decision),
                &[entry.clone(), entry]
            ),
            Err(DefinitionError::AmbiguousCatalogue)
        );
    }

    #[test]
    fn embedding_choices_need_verified_shared_space() {
        let a = node("p", "m1", "a");
        let b = node("q", "m2", "b");
        let definition = chain(vec![a.clone(), b.clone()], ModelPurpose::Embeddings);
        let left = eligible(
            a,
            ModelPurpose::Embeddings,
            FundingScope::Personal,
            Some("space-a"),
        );
        for (space, expected) in [
            (None, Err(DefinitionError::IncompatibleEmbeddings)),
            (
                Some("space-b"),
                Err(DefinitionError::IncompatibleEmbeddings),
            ),
            (Some("space-a"), Ok(())),
        ] {
            let right = eligible(
                b.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Installation,
                space,
            );
            assert_eq!(
                validate_virtual_model(&definition, &[left.clone(), right]),
                expected
            );
        }
    }

    #[test]
    fn bounded_definition_and_strict_wire_shape() {
        let mut d = chain(vec![], ModelPurpose::Chat);
        assert_eq!(
            validate_virtual_model(&d, &[]),
            Err(DefinitionError::InvalidNodeCount)
        );
        d.id = "model-name".into();
        assert_eq!(
            validate_virtual_model(&d, &[]),
            Err(DefinitionError::InvalidIdentity)
        );
        let raw = serde_json::json!({"providerId":"p","modelId":"m","connectionId":"a","funding":"installation"});
        assert!(serde_json::from_value::<ModelNode>(raw).is_err());
    }

    #[test]
    fn revisions_preserve_identity_and_purpose_without_mutating_previous_definition() {
        let a = node("p", "one", "personal");
        let b = node("q", "two", "host");
        let cat = [
            eligible(a.clone(), ModelPurpose::Chat, FundingScope::Personal, None),
            eligible(
                b.clone(),
                ModelPurpose::Chat,
                FundingScope::Installation,
                None,
            ),
        ];
        let current = chain(vec![a.clone(), b.clone()], ModelPurpose::Chat);
        let next =
            prepare_virtual_model_revision(&current, 1, "Renamed".into(), vec![b, a.clone()], &cat)
                .unwrap();
        assert_eq!(next.id, current.id);
        assert_eq!(next.purpose, current.purpose);
        assert_eq!(next.revision, 2);
        assert_eq!(next.name, "Renamed");
        assert_eq!(current.nodes[0], a);
        assert_eq!(current.revision, 1);
    }

    #[test]
    fn stale_noop_exhausted_and_invalid_revision_are_rejected() {
        let a = node("p", "one", "personal");
        let cat = [eligible(
            a.clone(),
            ModelPurpose::Chat,
            FundingScope::Personal,
            None,
        )];
        let mut current = chain(vec![a.clone()], ModelPurpose::Chat);
        assert_eq!(
            prepare_virtual_model_revision(&current, 0, "new".into(), vec![a.clone()], &cat),
            Err(RevisionError::StaleRevision)
        );
        assert_eq!(
            prepare_virtual_model_revision(
                &current,
                1,
                current.name.clone(),
                current.nodes.clone(),
                &cat
            ),
            Err(RevisionError::NoChange)
        );
        current.revision = 0;
        assert_eq!(
            prepare_virtual_model_revision(&current, 0, "new".into(), vec![a.clone()], &cat),
            Err(RevisionError::StaleRevision)
        );
        current.revision = u64::MAX;
        assert_eq!(
            prepare_virtual_model_revision(&current, u64::MAX, "new".into(), vec![a], &cat),
            Err(RevisionError::RevisionExhausted)
        );
    }

    #[test]
    fn edited_definition_rechecks_available_nodes_and_embedding_space() {
        let a = node("p", "one", "personal");
        let b = node("q", "two", "host");
        let current = chain(vec![a.clone()], ModelPurpose::Embeddings);
        let cat = [
            eligible(
                a.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Personal,
                Some("space-a"),
            ),
            eligible(
                b.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Installation,
                Some("space-b"),
            ),
        ];
        assert_eq!(
            prepare_virtual_model_revision(&current, 1, "changed".into(), vec![a.clone(), b], &cat),
            Err(RevisionError::Definition(
                DefinitionError::IncompatibleEmbeddings
            ))
        );
        assert_eq!(
            prepare_virtual_model_revision(&current, 1, "changed".into(), vec![a], &[]),
            Err(RevisionError::Definition(DefinitionError::UnavailableNode))
        );
    }

    #[test]
    fn embedding_membership_cannot_silently_change_stable_vector_space() {
        let a = node("p", "one", "personal");
        let b = node("q", "two", "host");
        let current = chain(vec![a.clone()], ModelPurpose::Embeddings);
        let cat = [
            eligible(
                a.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Personal,
                Some("space-a"),
            ),
            eligible(
                b.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Installation,
                Some("space-b"),
            ),
        ];
        assert_eq!(
            prepare_virtual_model_revision(&current, 1, "changed".into(), vec![b], &cat),
            Err(RevisionError::EmbeddingMembershipNeedsVerifiedSpace)
        );
        assert_eq!(
            prepare_virtual_model_revision(&current, 1, "renamed".into(), vec![a], &cat)
                .unwrap()
                .revision,
            2
        );
    }

    #[test]
    fn embedding_reorder_is_allowed_but_unpinned_same_space_replacement_is_not() {
        let a = node("p", "one", "personal");
        let b = node("q", "two", "host");
        let cat = [
            eligible(
                a.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Personal,
                Some("space-a"),
            ),
            eligible(
                b.clone(),
                ModelPurpose::Embeddings,
                FundingScope::Installation,
                Some("space-a"),
            ),
        ];
        let single = chain(vec![a.clone()], ModelPurpose::Embeddings);
        assert_eq!(
            prepare_virtual_model_revision(&single, 1, "changed".into(), vec![b.clone()], &cat),
            Err(RevisionError::EmbeddingMembershipNeedsVerifiedSpace)
        );
        let pair = chain(vec![a.clone(), b.clone()], ModelPurpose::Embeddings);
        assert_eq!(
            prepare_virtual_model_revision(
                &pair,
                1,
                "changed".into(),
                vec![b.clone(), a.clone()],
                &cat
            )
            .unwrap()
            .revision,
            2
        );
        let malformed = chain(vec![a.clone(), a.clone()], ModelPurpose::Embeddings);
        assert_eq!(
            prepare_virtual_model_revision(&malformed, 1, "changed".into(), vec![a, b], &cat),
            Err(RevisionError::EmbeddingMembershipNeedsVerifiedSpace)
        );
    }
}
