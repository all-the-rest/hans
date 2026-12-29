//! Opt-in native step resolution. The legacy path stays in agent_context;
//! a missing selection is the only compatibility fallback.
use super::Agent;
use crate::agents::AgentSpec;
use crate::db::Session;
use crate::run_pins::RunPins;
use crate::runtime_capability::{
    CapabilityId, CapabilityKind, CapabilityMetadata, SessionCapabilityState,
};
use crate::runtime_capability_catalog::{
    active_mcp_names, active_skills, authorized_catalog, validate_workspace_root,
};
use crate::runtime_capability_snapshot::{
    eligible, pin_visible, prompt_section, visible_manifest, CapabilityPin, VisibleCapabilitySource,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub enum RuntimeMode {
    Legacy,
    Blocked,
    Active {
        revision: i64,
        sources: Vec<VisibleCapabilitySource>,
    },
}

impl RuntimeMode {
    pub fn opted_in(&self) -> bool {
        !matches!(self, Self::Legacy)
    }
}

pub(super) struct RuntimeLive {
    pub state: SessionCapabilityState,
    pub catalog: Vec<CapabilityMetadata>,
    pub permissions: Vec<String>,
    pub stored_cap: Option<Vec<String>>,
}

impl RuntimeLive {
    pub(super) fn eligible_catalog(&self, pin: Option<&CapabilityPin>) -> Vec<CapabilityMetadata> {
        self.catalog
            .iter()
            .filter(|item| eligible(item, pin))
            .cloned()
            .collect()
    }
}

pub(super) struct RuntimeOffer {
    pub mode: RuntimeMode,
    pub tools: Vec<Value>,
    pub prompt: String,
    pub mcp_servers: Vec<String>,
    pub permissions: Vec<String>,
    pub registry: CapabilityPin,
    pub leases: BTreeMap<String, crate::mcp::RuntimeMcpLease>,
}

fn blocked(native: Vec<Value>) -> RuntimeOffer {
    RuntimeOffer {
        mode: RuntimeMode::Blocked,
        tools: native,
        prompt: String::new(),
        mcp_servers: Vec::new(),
        permissions: Vec::new(),
        registry: BTreeMap::new(),
        leases: BTreeMap::new(),
    }
}

pub(super) fn name(definition: &Value) -> &str {
    definition["function"]["name"].as_str().unwrap_or("")
}

impl Agent {
    /// Resolve only metadata, without connecting an MCP server. The stored
    /// row is owner-scoped; successful absence alone denotes legacy mode.
    pub(super) fn runtime_live(
        &self,
        session: &Session,
        username: &str,
        pins: &RunPins,
    ) -> Result<Option<RuntimeLive>, String> {
        let Some(state) = self.store.session_capability_state(&session.id, username)? else {
            return Ok(None);
        };
        let fresh = self
            .store
            .get_session(&session.id, username)?
            .ok_or_else(|| "runtime session unavailable".to_string())?;
        let snapshot = self.config_store.current();
        let config = snapshot.config.as_ref();
        if config.active_user(username).is_none() {
            return Err("runtime owner unavailable".to_string());
        }
        let permissions = config.permissions_for_user(username);
        let hard_cap =
            crate::mcp_subset::effective(pins.mcp_servers.as_deref(), fresh.mcp_servers.as_deref());
        validate_workspace_root(&self.sandbox, username, &state.selection)?;
        let catalog = authorized_catalog(
            &self.store,
            &self.mcp,
            &fresh.agent,
            username,
            &permissions,
            hard_cap.as_deref(),
        )?;
        Ok(Some(RuntimeLive {
            state,
            catalog,
            permissions,
            stored_cap: fresh.mcp_servers,
        }))
    }

    /// Build a model-visible offer. Only a selected, authorized MCP can
    /// connect; after that discovery side effect, re-resolve the live review
    /// and selection and remove anything that lost authority. A new
    /// selection during discovery never widens the original offer.
    pub(super) fn runtime_offer(
        &self,
        session: &Session,
        username: &str,
        spec: &'static AgentSpec,
        can_spawn: bool,
        pins: &mut RunPins,
    ) -> Option<RuntimeOffer> {
        let native = crate::tools::tool_definitions_for_agent(spec, can_spawn);
        let first = match self.runtime_live(session, username, pins) {
            Ok(None) => return None,
            Ok(Some(live)) => live,
            Err(_) => return Some(blocked(native)),
        };
        // A run that already captured legacy tools has no prior opt-in
        // capability authority; enabling opt-in later cannot expand it.
        if pins.is_pinned() && pins.tools.is_some() && pins.runtime_sources.is_none() {
            pins.runtime_sources = Some(BTreeMap::new());
            pins.runtime_leases = Some(BTreeMap::new());
        }
        let first_kind = first.eligible_catalog(pins.runtime_sources.as_ref());
        let first_names = active_mcp_names(&first_kind, &first.state.selection);
        let first_ids: BTreeSet<_> = first_kind
            .iter()
            .filter(|item| {
                item.id.kind() == CapabilityKind::Mcp && first.state.selection.active(&item.id)
            })
            .map(|item| item.id.clone())
            .collect();
        let external = crate::browser::turn_tool_definitions(
            self,
            spec,
            username,
            &session.id,
            &first.permissions,
            Some(&first_names),
        );
        let live = match self.runtime_live(session, username, pins) {
            Ok(Some(live)) => live,
            _ => return Some(blocked(native)),
        };
        let catalog = live.eligible_catalog(pins.runtime_sources.as_ref());
        let active_ids: BTreeSet<_> = catalog
            .iter()
            .filter(|item| first_ids.contains(&item.id) && live.state.selection.active(&item.id))
            .map(|item| item.id.clone())
            .collect();
        let names: Vec<_> = active_mcp_names(&catalog, &live.state.selection)
            .into_iter()
            .filter(|name| first_names.contains(name))
            .collect();
        let backend = self
            .browser
            .as_ref()
            .and_then(|manager| manager.runtime_backend_name());
        let backend_id = backend
            .as_ref()
            .and_then(|name| CapabilityId::parse(&format!("mcp:operator:{name}")).ok());
        let external_id = |def: &Value| {
            let name = name(def);
            if name.starts_with(crate::mcp::PREFIX) {
                crate::mcp::McpManager::capability_id_for_tool(username, name)
            } else if crate::browser::is_browser_call_name(name) {
                backend_id.clone()
            } else {
                None
            }
        };
        let mut tools = native;
        tools.extend(external.into_iter().filter(|definition| {
            if let Some(id) = external_id(definition) {
                active_ids.contains(&id)
            } else {
                crate::browser::is_browser_call_name(name(definition)) && backend.is_none()
            }
        }));
        tools.extend(crate::runtime_capability_tools::definitions(
            spec.id != "plan" && !pins.is_pinned(),
        ));
        if let Some(frozen) = pins.tools.as_ref() {
            // Frozen *actual* definitions can only narrow in opt-in mode.
            tools.retain(|definition| frozen.contains(definition));
        }
        // Duplicate names (including secret-scrubbed MCP aliases) are
        // ambiguous at dispatch and must never become an actual offer.
        let mut counts = BTreeMap::new();
        for definition in &tools {
            *counts.entry(name(definition).to_string()).or_insert(0usize) += 1;
        }
        tools.retain(|definition| counts.get(name(definition)) == Some(&1));
        let principal = crate::mcp::McpPrincipal {
            username: username.to_string(),
            session_id: Some(session.id.clone()),
        };
        let mut leases = BTreeMap::new();
        tools.retain(|definition| {
            let Some(id) = external_id(definition) else {
                return true;
            };
            let Some(item) = catalog.iter().find(|item| item.id == id) else {
                return false;
            };
            let public_name = name(definition);
            let direct = public_name.starts_with(crate::mcp::PREFIX);
            let full_name = if direct {
                public_name.to_string()
            } else if let Some(server) = backend.as_ref() {
                format!("mcp__{server}__{public_name}")
            } else {
                return false;
            };
            let Some(lease) = self.mcp.runtime_lease(
                spec.id,
                &principal,
                &live.permissions,
                &names,
                &full_name,
                direct.then_some(definition),
                item.revision,
            ) else {
                return false;
            };
            if pins.is_pinned()
                && pins.tools.is_some()
                && pins
                    .runtime_leases
                    .as_ref()
                    .and_then(|old| old.get(public_name))
                    .is_none_or(|old| !lease.same_offer(old))
            {
                return false;
            }
            leases.insert(public_name.to_string(), lease);
            true
        });
        let mut offers: BTreeMap<CapabilityId, Vec<Value>> = BTreeMap::new();
        for definition in &tools {
            if let Some(id) = external_id(definition) {
                offers.entry(id).or_default().push(definition.clone());
            }
        }
        let skills = match active_skills(&self.store, username, &catalog, &live.state.selection) {
            Ok(skills) => skills,
            Err(_) => {
                return Some(blocked(crate::tools::tool_definitions_for_agent(
                    spec, can_spawn,
                )))
            }
        };
        let sources = visible_manifest(
            &catalog,
            &live.state.selection,
            &skills,
            &offers,
            pins.runtime_sources.as_ref(),
        );
        if pins.is_pinned() && pins.tools.is_none() {
            pins.runtime_sources = Some(pin_visible(&catalog, &sources));
            pins.runtime_leases = Some(leases.clone());
            pins.tools = Some(tools.clone());
        }
        let prompt = prompt_section(&sources, &skills);
        let registry = pin_visible(&catalog, &sources);
        Some(RuntimeOffer {
            mode: RuntimeMode::Active {
                revision: live.state.revision,
                sources,
            },
            tools,
            prompt,
            mcp_servers: names,
            permissions: live.permissions,
            registry,
            leases,
        })
    }
}
