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
use crate::provider::{create_provider, NoProvider, Provider};
use crate::provider_config::{none_provider, ProviderConfig};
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
    pub is_default: bool,
    pub provider: Arc<dyn Provider>,
    config: ProviderConfig,
    key_present: bool,
    allowed_users: Vec<String>,
}

struct RegistryInner {
    entries: Vec<ModelEntry>,
    decision: Option<Arc<dyn Provider>>,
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
                is_default: spec.is_default,
                provider,
                key_present,
                allowed_users: provider_config.allowed_users.clone(),
                config: provider_config,
            });
        }
        if !entries.iter().any(|entry| entry.is_default) {
            if let Some(first) = entries.first_mut() {
                first.is_default = true;
            }
        }
        Ok(Self {
            inner: RwLock::new(RegistryInner { entries, decision }),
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

    pub fn decision_provider(&self) -> Option<Arc<dyn Provider>> {
        self.read().decision.clone()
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
                is_default: index == 0,
                provider,
                config: none_provider(),
                key_present: false,
                allowed_users: Vec::new(),
            })
            .collect();
        Self {
            inner: RwLock::new(RegistryInner { entries, decision }),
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

    pub fn replace_key(&self, id: &str, key: String) -> Result<(), String> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let entry = Self::entry_mut(&mut inner, id)?;
        entry.key_present = !key.is_empty();
        entry.config.api_key = Some(key);
        entry.provider = create_provider(&entry.config);
        Ok(())
    }

    pub fn clear_key(&self, id: &str) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Ok(entry) = Self::entry_mut(&mut inner, id) {
            entry.config.api_key = None;
            entry.key_present = false;
            entry.provider = Arc::new(NoProvider);
        }
    }

    pub fn provider_status(&self) -> Value {
        let inner = self.read();
        let data: Vec<Value> = inner
            .entries
            .iter()
            .map(|entry| {
                let mut item = json!({
                    "id": entry.id,
                    "label": entry.label,
                    "kind": entry.kind,
                    "hasApiKey": entry.key_present,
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
