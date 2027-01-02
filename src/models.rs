//! Model catalogue: named providers plus model entries built from config.
//!
//! Two shapes are accepted:
//! - legacy `"provider": {...}` (env `HANS_PROVIDER*` overrides apply only
//!   here), synthesized as provider `main` with one default entry; and
//! - `"providers": {"<name>": {...}, "decision": {...}}` with
//!   `"models": [{"id","provider","model","label","contextLimit","default"}]`.
//!   A model entry's `provider` is either a name referencing `providers` or an
//!   inline provider object (inline wins; it is registered under a synthetic
//!   `inline-<id>` name). `"provider"` together with `"providers"`/`"models"`
//!   is an error, and a `providers` map without a catalogue model is rejected.
//!
//! `providers.decision`, when present, is exposed via
//! [`ModelRegistry::decision_provider`] and is not a catalogue model unless a
//! `"models"` entry also references it.
//!
//! `allowedUsers` on a provider (or inline provider) restricts which users
//! may see a model in the catalogue and resolve it for a turn; empty means
//! every authenticated user.

use crate::config::Config;
use crate::provider::{create_provider, Provider};
use crate::provider_config::{none_provider, InputModalities, ProviderConfig};
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};

pub use crate::provider_config::{
    parse_models_config, parse_provider_config, ModelEntrySpec, ParsedModels,
};

pub struct ModelEntry {
    pub id: String,
    pub label: String,
    pub provider_name: String,
    pub kind: String,
    pub context_limit: Option<u64>,
    input_modalities: InputModalities,
    pub is_default: bool,
    pub provider: Arc<dyn Provider>,
    config: ProviderConfig,
    key_present: bool,
    allowed_users: Vec<String>,
    /// Operator prompt-guidance override (`models[i].promptGuidance`).
    pub prompt_guidance: Option<String>,
}

/// Lightweight model identity for per-step prompt selection (#104): no
/// secrets and no base URL.
#[derive(Clone, Debug)]
pub struct ModelIdentity {
    pub kind: String,
    pub model_id: String,
    pub alias: String,
    pub prompt_guidance: Option<String>,
}

struct RegistryInner {
    entries: Vec<ModelEntry>,
    decision: Option<Arc<dyn Provider>>,
    decision_config: Option<ProviderConfig>,
}

/// Sanitized snapshot of one model entry (never contains key material or the
/// base URL except inside `config` for in-process probing callers; HTTP
/// surfaces must use the JSON builders, which omit both).
#[derive(Clone, Debug)]
pub struct EntrySnapshot {
    pub id: String,
    pub label: String,
    pub provider_name: String,
    pub kind: String,
    pub context_limit: Option<u64>,
    pub is_default: bool,
    pub has_api_key: bool,
    pub configured: bool,
    pub config: ProviderConfig,
}

/// Whether a provider config is usable, without network access.
pub fn is_configured(kind: &str, has_api_key: bool, config: &ProviderConfig) -> bool {
    match kind {
        "openai" | "anthropic" | "system-one" | "jev" => has_api_key,
        "opencode" => {
            !config.base_url.as_deref().unwrap_or("").is_empty()
                && !config.model.as_deref().unwrap_or("").is_empty()
        }
        "fake" => true,
        _ => false,
    }
}

pub struct ModelRegistry {
    inner: RwLock<RegistryInner>,
}

impl ModelRegistry {
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let decision = config
            .decision_provider
            .as_ref()
            .map(|decision| create_provider(decision));
        let mut entries = Vec::with_capacity(config.model_entries.len());
        for spec in &config.model_entries {
            let mut provider_config = config
                .providers
                .get(&spec.provider_name)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "model {} refers to unknown provider {}",
                        spec.id, spec.provider_name
                    )
                })?;
            if let Some(model) = &spec.model {
                provider_config.model = Some(model.clone());
            }
            let key_present = provider_config
                .api_key
                .as_deref()
                .is_some_and(|key| !key.is_empty());
            // A model entry referencing `decision` shares the single
            // decision-provider instance instead of building a second one.
            let provider = if spec.provider_name == "decision" {
                decision
                    .clone()
                    .unwrap_or_else(|| create_provider(&provider_config))
            } else {
                create_provider(&provider_config)
            };
            entries.push(ModelEntry {
                id: spec.id.clone(),
                label: spec.label.clone(),
                provider_name: spec.provider_name.clone(),
                kind: provider_config.kind.clone(),
                context_limit: spec.context_limit,
                input_modalities: spec.input_modalities,
                is_default: spec.is_default,
                provider,
                key_present,
                allowed_users: provider_config.allowed_users.clone(),
                config: provider_config,
                prompt_guidance: spec.prompt_guidance.clone(),
            });
        }
        if !entries.iter().any(|entry| entry.is_default) {
            if let Some(first) = entries.first_mut() {
                first.is_default = true;
            }
        }
        Ok(Self {
            inner: RwLock::new(RegistryInner {
                entries,
                decision,
                decision_config: config.decision_provider.clone(),
            }),
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, RegistryInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn allowed(entry: &ModelEntry, user: Option<&str>) -> bool {
        match user {
            Some(user) => {
                entry.allowed_users.is_empty()
                    || entry.allowed_users.iter().any(|allowed| allowed == user)
            }
            // Without a user context a restricted entry stays invisible
            // (fail closed).
            None => entry.allowed_users.is_empty(),
        }
    }

    fn catalogue_for(inner: &RegistryInner, user: Option<&str>) -> Value {
        let visible: Vec<&ModelEntry> = inner
            .entries
            .iter()
            .filter(|entry| Self::allowed(entry, user))
            .collect();
        let default_id = visible
            .iter()
            .find(|entry| entry.is_default)
            .or_else(|| visible.first())
            .map(|entry| entry.id.clone())
            .unwrap_or_default();
        let data: Vec<Value> = visible
            .iter()
            .map(|entry| {
                let mut item = json!({
                    "id": entry.id,
                    "label": entry.label,
                    "providerId": entry.provider_name,
                    "providerName": entry.kind,
                    "configured": is_configured(&entry.kind, entry.key_present, &entry.config),
                    "default": entry.id == default_id,
                });
                if let Some(limit) = entry.context_limit {
                    item["contextLimit"] = json!(limit);
                }
                item
            })
            .collect();
        json!({
            "data": data,
            "default": if default_id.is_empty() { Value::Null } else { json!(default_id) },
        })
    }

    pub fn catalogue(&self) -> Value {
        let inner = self.read();
        Self::catalogue_for(&inner, None)
    }

    pub fn catalogue_for_user(&self, user: &str) -> Value {
        let inner = self.read();
        Self::catalogue_for(&inner, Some(user))
    }

    fn default_id_inner(inner: &RegistryInner, user: Option<&str>) -> String {
        inner
            .entries
            .iter()
            .filter(|entry| Self::allowed(entry, user))
            .find(|entry| entry.is_default)
            .or_else(|| {
                inner
                    .entries
                    .iter()
                    .find(|entry| Self::allowed(entry, user))
            })
            .map(|entry| entry.id.clone())
            .unwrap_or_default()
    }

    /// Installation default, distinct from a user's effective (filtered) default.
    pub(crate) fn installation_default_id(&self) -> Option<String> {
        self.read()
            .entries
            .iter()
            .find(|entry| entry.is_default)
            .map(|entry| entry.id.clone())
    }

    /// Called only after a validated durable config write under the shared
    /// config writer lock. Provider objects and existing sessions are unchanged.
    pub(crate) fn select_installation_default(&self, id: &str) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        debug_assert!(inner.entries.iter().any(|entry| entry.id == id));
        for entry in &mut inner.entries {
            entry.is_default = entry.id == id;
        }
    }

    pub fn default_id(&self) -> String {
        let inner = self.read();
        Self::default_id_inner(&inner, None)
    }

    pub fn default_id_for_user(&self, user: &str) -> String {
        let inner = self.read();
        Self::default_id_inner(&inner, Some(user))
    }

    pub fn ids(&self) -> Vec<String> {
        self.read()
            .entries
            .iter()
            .map(|entry| entry.id.clone())
            .collect()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.read().entries.iter().any(|entry| entry.id == id)
    }

    pub fn ids_for_user(&self, user: &str) -> Vec<String> {
        self.read()
            .entries
            .iter()
            .filter(|entry| Self::allowed(entry, Some(user)))
            .map(|entry| entry.id.clone())
            .collect()
    }

    pub fn contains_for_user(&self, id: &str, user: &str) -> bool {
        self.read()
            .entries
            .iter()
            .any(|entry| entry.id == id && Self::allowed(entry, Some(user)))
    }

    pub fn resolve(&self, id: Option<&str>) -> Option<(String, Arc<dyn Provider>)> {
        self.resolve_as(id, None)
    }

    fn resolve_as(
        &self,
        id: Option<&str>,
        user: Option<&str>,
    ) -> Option<(String, Arc<dyn Provider>)> {
        let inner = self.read();
        let visible = || {
            inner
                .entries
                .iter()
                .filter(move |entry| Self::allowed(entry, user))
        };
        let entry = match id {
            Some(wanted) => visible().find(|entry| entry.id == wanted)?,
            None => visible()
                .find(|entry| entry.is_default)
                .or_else(|| visible().next())?,
        };
        Some((entry.id.clone(), entry.provider.clone()))
    }

    pub fn resolve_for_user(
        &self,
        id: Option<&str>,
        user: &str,
    ) -> Option<(String, Arc<dyn Provider>)> {
        self.resolve_as(id, Some(user))
    }

    /// Lightweight identity for prompt selection (#104): the configured
    /// upstream model (may be empty), catalogue alias, provider kind and the
    /// operator guidance override. No key material or base URL.
    pub fn identity(&self, id: &str) -> Option<ModelIdentity> {
        let inner = self.read();
        let entry = inner.entries.iter().find(|entry| entry.id == id)?;
        Some(ModelIdentity {
            kind: entry.kind.clone(),
            model_id: entry.config.model.clone().unwrap_or_default(),
            alias: entry.id.clone(),
            prompt_guidance: entry.prompt_guidance.clone(),
        })
    }

    /// Configured `contextLimit` for a catalogue entry, when it has one.
    pub fn context_limit(&self, id: &str) -> Option<u64> {
        self.read()
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.context_limit)
    }

    /// Internal image format for the exact selected effective provider. No
    /// catalogue capability is advertised until the whole consumer is wired.
    pub(crate) fn selected_vision_format(
        &self,
        id: &str,
        user: &str,
        provider: &Arc<dyn Provider>,
    ) -> Option<crate::provider_vision_wire::WireFormat> {
        let inner = self.read();
        let entry = inner.entries.iter().find(|entry| {
            entry.id == id
                && Self::allowed(entry, Some(user))
                && Arc::ptr_eq(&entry.provider, provider)
        })?;
        if entry.provider_name == "decision"
            || entry.input_modalities != InputModalities::TextAndImage
            || !is_configured(&entry.kind, entry.key_present, &entry.config)
        {
            return None;
        }
        match entry.kind.as_str() {
            "openai" => Some(crate::provider_vision_wire::WireFormat::OpenAi),
            "anthropic" => Some(crate::provider_vision_wire::WireFormat::Anthropic),
            _ => None,
        }
    }

    /// Return limits only for the actual native provider handle selected for
    /// this owner. An absent configured output reserve is not guessed.
    pub(crate) fn native_compaction_limits(
        &self,
        id: &str,
        user: &str,
        provider: &Arc<dyn Provider>,
    ) -> Option<(u64, u64, usize)> {
        let inner = self.read();
        let entry = inner.entries.iter().find(|e| {
            e.id == id && Self::allowed(e, Some(user)) && Arc::ptr_eq(&e.provider, provider)
        })?;
        // Multiple aliases may share the decision provider while overriding
        // their catalogue model. Its exact wire identity is not guaranteed.
        if entry.provider_name == "decision" {
            return None;
        }
        let context = entry.context_limit?;
        let output = match entry.kind.as_str() {
            "openai" => entry.config.max_tokens?,
            "anthropic" => entry.config.max_tokens.unwrap_or(4096),
            _ => return None,
        };
        if output == 0 || output >= context {
            return None;
        }
        Some((
            context,
            output,
            entry.config.model.as_ref().map_or(0, String::len),
        ))
    }

    pub fn decision_provider(&self) -> Option<Arc<dyn Provider>> {
        self.read().decision.clone()
    }

    /// Rebuild the catalogue from a freshly validated config snapshot (#104
    /// hot reload of `models`). Entries are swapped in place under the write
    /// lock so existing `Arc<ModelRegistry>` handles observe the new prompt
    /// guidance, labels, defaults or provider routing on the next step.
    pub fn apply_config(&self, config: &Config) -> Result<(), String> {
        let next = Self::from_config(config)?;
        let next = next
            .inner
            .into_inner()
            .unwrap_or_else(|error| error.into_inner());
        *self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
        Ok(())
    }

    /// Build a registry directly from provider handles (embedding/tests).
    /// The first entry becomes the default model.
    pub fn from_parts(
        entries: Vec<(String, Arc<dyn Provider>)>,
        decision: Option<Arc<dyn Provider>>,
    ) -> Self {
        let entries = entries
            .into_iter()
            .enumerate()
            .map(|(index, (id, provider))| ModelEntry {
                label: id.clone(),
                id,
                provider_name: String::new(),
                kind: String::new(),
                context_limit: None,
                input_modalities: InputModalities::TextOnly,
                is_default: index == 0,
                provider,
                config: none_provider(),
                key_present: false,
                allowed_users: Vec::new(),
                prompt_guidance: None,
            })
            .collect();
        Self {
            inner: RwLock::new(RegistryInner {
                entries,
                decision,
                decision_config: None,
            }),
        }
    }

    fn entry_mut<'a>(inner: &'a mut RegistryInner, id: &str) -> Result<&'a mut ModelEntry, String> {
        inner
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .ok_or_else(|| format!("unknown model: {id}"))
    }

    pub fn has_api_key(&self, id: &str) -> bool {
        self.read()
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .is_some_and(|entry| entry.key_present)
    }

    /// Provider name backing a model id (admin credential routing, #60).
    pub fn provider_name_for(&self, id: &str) -> Option<String> {
        self.read()
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.provider_name.clone())
    }

    /// Apply `key` to every entry sharing the target model's provider (one
    /// provider config backs many models; the decision instance follows when
    /// the shared provider is `decision`).
    pub fn replace_key(&self, id: &str, key: String) -> Result<(), String> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let provider_name = Self::entry_mut(&mut inner, id)?.provider_name.clone();
        let mut decision_config: Option<ProviderConfig> = None;
        for entry in inner
            .entries
            .iter_mut()
            .filter(|e| e.provider_name == provider_name)
        {
            entry.key_present = !key.is_empty();
            entry.config.api_key = Some(key.clone());
            entry.provider = create_provider(&entry.config);
            decision_config = Some(entry.config.clone());
        }
        if provider_name == "decision" {
            if let Some(config) = decision_config.clone().or(inner.decision_config.clone()) {
                inner.decision = Some(create_provider(&config));
                inner.decision_config = Some(config);
            }
        }
        Ok(())
    }

    pub fn clear_key(&self, id: &str) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(provider_name) = inner
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.provider_name.clone())
        else {
            return;
        };
        let mut decision_config: Option<ProviderConfig> = None;
        for entry in inner
            .entries
            .iter_mut()
            .filter(|e| e.provider_name == provider_name)
        {
            entry.config.api_key = None;
            entry.key_present = false;
            // Remote kinds resolve to NoProvider guidance via
            // `create_provider`; opencode keeps its (key-optional) connector.
            entry.provider = create_provider(&entry.config);
            decision_config = Some(entry.config.clone());
        }
        if provider_name == "decision" {
            if let Some(config) = decision_config.clone().or(inner.decision_config.clone()) {
                inner.decision = Some(create_provider(&config));
                inner.decision_config = Some(config);
            }
        }
    }

    fn snapshot(entry: &ModelEntry) -> EntrySnapshot {
        EntrySnapshot {
            id: entry.id.clone(),
            label: entry.label.clone(),
            provider_name: entry.provider_name.clone(),
            kind: entry.kind.clone(),
            context_limit: entry.context_limit,
            is_default: entry.is_default,
            has_api_key: entry.key_present,
            configured: is_configured(&entry.kind, entry.key_present, &entry.config),
            config: entry.config.clone(),
        }
    }

    /// All entries, unfiltered (admin/doctor surfaces).
    pub fn snapshots(&self) -> Vec<EntrySnapshot> {
        self.read().entries.iter().map(Self::snapshot).collect()
    }

    /// Entries visible to `user` (same rule as the catalogue).
    pub fn snapshots_for_user(&self, user: &str) -> Vec<EntrySnapshot> {
        let inner = self.read();
        inner
            .entries
            .iter()
            .filter(|entry| Self::allowed(entry, Some(user)))
            .map(Self::snapshot)
            .collect()
    }

    /// Decision-provider snapshot, when a decision provider is configured.
    pub fn decision_snapshot(&self) -> Option<EntrySnapshot> {
        let inner = self.read();
        let config = inner.decision_config.clone()?;
        let has_api_key = config.api_key.as_deref().is_some_and(|key| !key.is_empty());
        Some(EntrySnapshot {
            id: "decision".to_string(),
            label: "decision".to_string(),
            provider_name: "decision".to_string(),
            kind: config.kind.clone(),
            context_limit: None,
            is_default: false,
            has_api_key,
            configured: is_configured(&config.kind, has_api_key, &config),
            config,
        })
    }

    pub fn provider_status(&self) -> Value {
        let data: Vec<Value> = self
            .snapshots()
            .iter()
            .map(|entry| {
                let mut item = json!({
                    "id": entry.id,
                    "label": entry.label,
                    "kind": entry.kind,
                    "hasApiKey": entry.has_api_key,
                    "configured": entry.configured,
                    "default": entry.is_default,
                });
                if let Some(limit) = entry.context_limit {
                    item["contextLimit"] = json!(limit);
                }
                item
            })
            .collect();
        json!({"data": data})
    }
}

#[cfg(test)]
#[path = "models_tests.rs"]
mod tests;
