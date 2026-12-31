//! Leaf provider/model configuration parsing shared by `config.rs`,
//! `provider.rs` and `models.rs`. No dependency on the registry or provider
//! factory.

use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub kind: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub model: Option<String>,
    pub temperature: f64,
    pub max_tokens: Option<u64>,
    pub timeout_ms: u64,
    pub script: Vec<Value>,
    /// Typed System One questions; only accepted for `system-one`/`jev`.
    pub questions: Option<Value>,
    /// Usernames allowed to use this model/provider. Empty allows every
    /// authenticated user; a non-empty list is enforced by the registry.
    pub allowed_users: Vec<String>,
}

fn fail<T>(message: impl Into<String>) -> Result<T, String> {
    Err(message.into())
}

/// Remote API kinds that need a non-empty apiKey to be usable.
pub fn is_remote_kind(kind: &str) -> bool {
    is_remote(kind)
}

fn is_remote(kind: &str) -> bool {
    matches!(kind, "openai" | "anthropic" | "system-one" | "jev")
}

/// Kinds whose effective model is mandatory (a `models` entry may supply it).
fn requires_model(kind: &str) -> bool {
    is_remote(kind) || kind == "opencode"
}

fn has_url_userinfo(url: &str) -> bool {
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    authority.contains('@')
}

/// Strict provider-object parser. `name` selects the error prefix: `None`
/// keeps the historical `provider.…` messages exactly; `Some(n)` reports
/// `providers.{n}.…`. Remote kinds require an http(s) baseUrl, a model and a
/// non-empty apiKey, exactly as the legacy single-provider path always has.
pub fn parse_provider_config(value: &Value, name: Option<&str>) -> Result<ProviderConfig, String> {
    let prefix = match name {
        Some(name) => format!("providers.{name}"),
        None => "provider".to_string(),
    };
    parse_provider_with_prefix(value, &prefix, true)
}

fn parse_provider_with_prefix(
    value: &Value,
    prefix: &str,
    require_model: bool,
) -> Result<ProviderConfig, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{prefix} must be an object"))?;
    let string_field = |key: &str| -> Result<Option<String>, String> {
        match object.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("{prefix}.{key} must be a string")),
        }
    };
    let kind = string_field("type")?.unwrap_or_else(|| "none".to_string());
    if !matches!(
        kind.as_str(),
        "none" | "openai" | "fake" | "anthropic" | "system-one" | "jev" | "opencode"
    ) {
        return fail(format!(
            "{prefix}.type must be \"none\", \"openai\", \"anthropic\", \"system-one\", \"jev\", \"fake\" or \"opencode\""
        ));
    }
    let base_url = string_field("baseUrl")?;
    let api_key = string_field("apiKey")?;
    let model = string_field("model")?;
    if kind == "opencode" {
        // Explicit operator config only: a serve base URL plus a model
        // allowlist (here or on the referencing model entry). The bearer key
        // is optional and never auto-discovered. URL credentials are refused
        // so a key cannot hide in `baseUrl` and leak via status output.
        let url = base_url.as_deref().unwrap_or("");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return fail(format!("{prefix}.baseUrl must be an http(s) URL"));
        }
        if has_url_userinfo(url) {
            return fail(format!("{prefix}.baseUrl must not contain URL credentials"));
        }
        if require_model && model.as_deref().unwrap_or("").is_empty() {
            return fail(format!("{prefix}.model is required"));
        }
    } else if is_remote(&kind) {
        let url = base_url.as_deref().unwrap_or("");
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return fail(format!("{prefix}.baseUrl must be an http(s) URL"));
        }
        if require_model && model.as_deref().unwrap_or("").is_empty() {
            return fail(format!("{prefix}.model is required"));
        }
        // An absent apiKey stays fail-closed. An explicit empty string is the
        // runtime-unconfigured state written by `DELETE .../key` (issue #60):
        // the model loads but resolves to NoProvider until a key is set.
        if api_key.is_none() {
            if prefix == "provider" {
                return fail(format!("{prefix}.apiKey is required (or set HANS_API_KEY)"));
            }
            return fail(format!("{prefix}.apiKey is required"));
        }
    }
    let questions = object
        .get("questions")
        .filter(|value| !value.is_null())
        .cloned();
    if let Some(questions) = &questions {
        if !questions.is_object() {
            return fail(format!("{prefix}.questions must be a JSON object"));
        }
        if !matches!(kind.as_str(), "system-one" | "jev") {
            return fail(format!(
                "{prefix}.questions is only supported for \"system-one\"/\"jev\""
            ));
        }
    }
    let temperature = object
        .get("temperature")
        .and_then(Value::as_f64)
        .unwrap_or(0.2);
    if !temperature.is_finite() {
        return fail(format!("{prefix}.temperature must be a finite number"));
    }
    let max_tokens = object
        .get("maxTokens")
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .map(|value| value as u64);
    let timeout_ms = object
        .get("timeoutMs")
        .and_then(Value::as_i64)
        .unwrap_or(120_000);
    if timeout_ms < 1000 {
        return fail(format!("{prefix}.timeoutMs must be >= 1000"));
    }
    let script = object
        .get("script")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let allowed_users = match object.get("allowedUsers") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(values)) => {
            let mut names = Vec::with_capacity(values.len());
            for (index, entry) in values.iter().enumerate() {
                let name = entry
                    .as_str()
                    .ok_or_else(|| format!("{prefix}.allowedUsers[{index}] must be a string"))?;
                names.push(name.to_string());
            }
            names
        }
        Some(_) => return fail(format!("{prefix}.allowedUsers must be an array of strings")),
    };
    Ok(ProviderConfig {
        kind,
        base_url,
        api_key,
        model,
        temperature,
        max_tokens,
        timeout_ms: timeout_ms as u64,
        script,
        questions,
        allowed_users,
    })
}

fn require_remote_model(config: &ProviderConfig, prefix: &str) -> Result<(), String> {
    if requires_model(&config.kind) && config.model.as_deref().unwrap_or("").is_empty() {
        return fail(format!("{prefix}.model is required"));
    }
    Ok(())
}

/// Operator-declared input capability. Text remains mandatory and is the
/// default even for a provider family that has an image-capable wire format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputModalities {
    #[default]
    TextOnly,
    TextAndImage,
}

fn parse_input_modalities(value: Option<&Value>, index: usize) -> Result<InputModalities, String> {
    let Some(value) = value else {
        return Ok(InputModalities::TextOnly);
    };
    let invalid = || {
        format!("models[{index}].inputModalities must contain text and optionally image, without duplicates")
    };
    let entries = value.as_array().ok_or_else(&invalid)?;
    let mut text = false;
    let mut image = false;
    for entry in entries {
        match entry.as_str() {
            Some("text") if !text => text = true,
            Some("image") if !image => image = true,
            _ => return Err(invalid()),
        }
    }
    if !text {
        return Err(invalid());
    }
    Ok(if image {
        InputModalities::TextAndImage
    } else {
        InputModalities::TextOnly
    })
}

#[derive(Clone, Debug)]
pub struct ModelEntrySpec {
    pub id: String,
    pub label: String,
    pub provider_name: String,
    pub model: Option<String>,
    pub context_limit: Option<u64>,
    pub input_modalities: InputModalities,
    pub is_default: bool,
    /// Operator prompt-guidance override (`models[i].promptGuidance`);
    /// server-side prompt text, never exposed over HTTP.
    pub prompt_guidance: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ParsedModels {
    pub providers: BTreeMap<String, ProviderConfig>,
    pub entries: Vec<ModelEntrySpec>,
    pub decision_provider: Option<ProviderConfig>,
    /// Effective provider config of the default entry (legacy `provider`).
    pub default_provider: ProviderConfig,
}

pub(crate) fn none_provider() -> ProviderConfig {
    ProviderConfig {
        kind: "none".to_string(),
        base_url: None,
        api_key: None,
        model: None,
        temperature: 0.2,
        max_tokens: None,
        timeout_ms: 120_000,
        script: Vec::new(),
        questions: None,
        allowed_users: Vec::new(),
    }
}

fn valid_model_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= 128
        && !id.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Parse `"providers"`/`"models"` (either or both). The caller owns the
/// `"provider"` + `"models"` conflict check and the legacy path.
pub fn parse_models_config(root: &Value) -> Result<ParsedModels, String> {
    let object = root
        .as_object()
        .ok_or_else(|| "config must be a JSON object".to_string())?;
    let has_models = object.contains_key("models");
    let has_providers = object.contains_key("providers");
    // Models may be deferred below; in the providers map parse with the model
    // requirement relaxed when a models entry can supply it.
    let mut providers: BTreeMap<String, ProviderConfig> = BTreeMap::new();
    if has_providers {
        let raw = object
            .get("providers")
            .and_then(Value::as_object)
            .ok_or_else(|| "config.providers must be an object".to_string())?;
        if raw.is_empty() {
            return fail("config.providers must not be empty");
        }
        for (name, value) in raw {
            if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return fail(format!("config.providers name is invalid: {name:?}"));
            }
            let prefix = format!("providers.{name}");
            providers.insert(
                name.clone(),
                parse_provider_with_prefix(value, &prefix, !has_models)?,
            );
        }
    }

    if !has_models {
        // Providers without models: one synthesized entry per provider,
        // except `decision`, in name order.
        if !has_providers {
            return Ok(ParsedModels {
                providers,
                entries: Vec::new(),
                decision_provider: None,
                default_provider: none_provider(),
            });
        }
        let decision_provider = providers.get("decision").cloned();
        let mut entries = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        for (name, config) in &providers {
            if name == "decision" {
                continue;
            }
            require_remote_model(config, &format!("providers.{name}"))?;
            let id = config
                .model
                .clone()
                .filter(|model| !model.is_empty())
                .unwrap_or_else(|| name.clone());
            if !seen_ids.insert(id.clone()) {
                return fail(format!(
                    "config.providers synthesizes duplicate model id: {id}"
                ));
            }
            entries.push(ModelEntrySpec {
                label: id.clone(),
                id,
                provider_name: name.clone(),
                model: None,
                context_limit: None,
                input_modalities: InputModalities::TextOnly,
                is_default: entries.is_empty(),
                prompt_guidance: None,
            });
        }
        if entries.is_empty() {
            return fail(
                "config.providers must define at least one catalogue model (providers.decision alone is not a model)",
            );
        }
        let default_provider = entries
            .first()
            .and_then(|entry| providers.get(&entry.provider_name).cloned())
            .unwrap_or_else(none_provider);
        return Ok(ParsedModels {
            providers,
            entries,
            decision_provider,
            default_provider,
        });
    }

    let models = object
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| "config.models must be an array".to_string())?;
    if models.is_empty() {
        return fail("config.models must not be empty");
    }
    if !has_providers {
        // Inline-provider entries are allowed without a providers map; string
        // references are not.
        for (index, entry) in models.iter().enumerate() {
            match entry.get("provider") {
                Some(Value::Object(_)) => {}
                Some(Value::String(_)) => {
                    return fail("config.models requires config.providers");
                }
                _ => return fail(format!("models[{index}].provider is required")),
            }
        }
    }

    let mut entries: Vec<ModelEntrySpec> = Vec::with_capacity(models.len());
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut defaults = 0usize;
    for (index, entry) in models.iter().enumerate() {
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| format!("models[{index}] must be an object"))?;
        let id = entry_obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("models[{index}].id must be a string"))?;
        if !valid_model_id(id) {
            return fail(format!(
                "models[{index}].id must be non-empty, at most 128 characters, without whitespace or control characters"
            ));
        }
        if !seen_ids.insert(id.to_string()) {
            return fail(format!("config.models duplicates model id: {id}"));
        }
        let provider_name = match entry_obj.get("provider") {
            Some(Value::String(name)) => {
                if !providers.contains_key(name) {
                    return fail(format!(
                        "models[{index}].provider refers to unknown provider: {name}"
                    ));
                }
                name.clone()
            }
            Some(Value::Object(inline)) => {
                let prefix = format!("models[{index}].provider");
                let config =
                    parse_provider_with_prefix(&Value::Object(inline.clone()), &prefix, false)?;
                let mut synthetic = format!("inline-{id}");
                let mut suffix = 2;
                while providers.contains_key(&synthetic) {
                    synthetic = format!("inline-{id}-{suffix}");
                    suffix += 1;
                }
                providers.insert(synthetic.clone(), config);
                synthetic
            }
            _ => return fail(format!("models[{index}].provider is required")),
        };
        let model = match entry_obj.get("model") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if text.is_empty() => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => return fail(format!("models[{index}].model must be a string")),
        };
        let label = match entry_obj.get("label") {
            None | Some(Value::Null) => id.to_string(),
            Some(Value::String(text)) if text.is_empty() => id.to_string(),
            Some(Value::String(text)) => text.clone(),
            Some(_) => return fail(format!("models[{index}].label must be a string")),
        };
        let context_limit = match entry_obj.get("contextLimit") {
            None | Some(Value::Null) => None,
            Some(value) => Some(value.as_u64().filter(|limit| *limit > 0).ok_or_else(|| {
                format!("models[{index}].contextLimit must be a positive integer")
            })?),
        };
        let is_default = match entry_obj.get("default") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return fail(format!("models[{index}].default must be a boolean")),
        };
        if is_default {
            defaults += 1;
        }
        let prompt_guidance = match entry_obj.get("promptGuidance") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => {
                let invalid_control = text
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t');
                let trimmed = text.trim();
                let invalid = invalid_control || trimmed.chars().count() > 4000;
                if invalid {
                    return fail(format!(
                        "models[{index}].promptGuidance must be a string of at most 4000 characters"
                    ));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Some(_) => {
                return fail(format!(
                    "models[{index}].promptGuidance must be a string of at most 4000 characters"
                ))
            }
        };
        let input_modalities = parse_input_modalities(entry_obj.get("inputModalities"), index)?;
        entries.push(ModelEntrySpec {
            id: id.to_string(),
            label,
            provider_name,
            model,
            context_limit,
            input_modalities,
            is_default,
            prompt_guidance,
        });
    }
    if defaults > 1 {
        return fail("config.models must have at most one default entry");
    }
    if defaults == 0 {
        entries[0].is_default = true;
    }

    // Effective model (entry.model wins, else the provider's) must satisfy the
    // remote requirements now that both places are known.
    let mut effective: Vec<ProviderConfig> = Vec::with_capacity(entries.len());
    for (index, spec) in entries.iter().enumerate() {
        let mut config = providers
            .get(&spec.provider_name)
            .cloned()
            .ok_or_else(|| format!("models[{index}].provider refers to unknown provider"))?;
        if let Some(model) = &spec.model {
            config.model = Some(model.clone());
        }
        require_remote_model(&config, &format!("providers.{}", spec.provider_name))?;
        if spec.input_modalities == InputModalities::TextAndImage
            && (spec.provider_name == "decision"
                || !matches!(config.kind.as_str(), "openai" | "anthropic"))
        {
            return fail(format!("models[{index}].inputModalities image requires an openai or anthropic model provider"));
        }
        effective.push(config);
    }
    // Unreferenced providers (other than `decision`) keep the strict rule.
    let referenced: HashSet<&str> = entries.iter().map(|e| e.provider_name.as_str()).collect();
    for (name, config) in &providers {
        if name != "decision" && !referenced.contains(name.as_str()) {
            require_remote_model(config, &format!("providers.{name}"))?;
        }
    }
    let decision_provider = providers.get("decision").map(|base| {
        // A models entry referencing `decision` supplies its effective model.
        entries
            .iter()
            .find(|entry| entry.provider_name == "decision")
            .map(|entry| effective[entries.iter().position(|e| e.id == entry.id).unwrap()].clone())
            .unwrap_or_else(|| base.clone())
    });
    if let Some(decision) = &decision_provider {
        require_remote_model(decision, "providers.decision")?;
    }
    let default_index = entries
        .iter()
        .position(|entry| entry.is_default)
        .unwrap_or(0);
    Ok(ParsedModels {
        providers,
        entries,
        decision_provider,
        default_provider: effective[default_index].clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn models_with_prompt_guidance(guidance: Value) -> Value {
        json!({
            "providers": {"p": {"type": "fake", "model": "gpt-6.3-astra"}},
            "models": [{
                "id": "m",
                "provider": "p",
                "promptGuidance": guidance
            }]
        })
    }

    #[test]
    fn input_modalities_default_to_text_and_are_per_model() {
        let parsed = parse_models_config(&json!({
            "providers": {"p": {"type": "openai", "baseUrl": "https://example.test", "apiKey": "fixture", "model": "ordinary"}},
            "models": [
                {"id":"plain", "provider":"p"},
                {"id":"vision", "provider":"p", "model":"image-model", "inputModalities":["text","image"]},
                {"id":"reverse", "provider":"p", "inputModalities":["image","text"]}
            ]
        })).unwrap();
        assert_eq!(
            parsed.entries[0].input_modalities,
            InputModalities::TextOnly
        );
        assert_eq!(
            parsed.entries[1].input_modalities,
            InputModalities::TextAndImage
        );
        assert_eq!(
            parsed.entries[2].input_modalities,
            InputModalities::TextAndImage
        );
        let synthesized = parse_models_config(&json!({
            "providers": {"p": {"type":"anthropic","baseUrl":"https://example.test","apiKey":"fixture","model":"image-model"}}
        })).unwrap();
        assert_eq!(
            synthesized.entries[0].input_modalities,
            InputModalities::TextOnly
        );
        let inline = parse_models_config(&json!({
            "models": [{"id":"image", "provider":{"type":"anthropic","baseUrl":"https://example.test","apiKey":"fixture","model":"image-model"}, "inputModalities":["text","image"]}]
        })).unwrap();
        assert_eq!(
            inline.entries[0].input_modalities,
            InputModalities::TextAndImage
        );
    }

    #[test]
    fn input_modalities_are_explicit_and_limited_to_supported_provider_families() {
        for invalid in [
            json!(null),
            json!("text"),
            json!([]),
            json!(["image"]),
            json!(["text", "text"]),
            json!(["text", "image", "image"]),
            json!(["text", "audio"]),
            json!(["text", true]),
        ] {
            let root = json!({
                "providers": {"p":{"type":"openai","baseUrl":"https://example.test","apiKey":"fixture","model":"ordinary"}},
                "models": [{"id":"m","provider":"p","inputModalities":invalid}]
            });
            assert!(parse_models_config(&root)
                .unwrap_err()
                .contains("inputModalities"));
        }
        let text_only = parse_models_config(&json!({
            "providers": {"p":{"type":"fake"}},
            "models": [{"id":"m","provider":"p","inputModalities":["text"]}]
        }))
        .unwrap();
        assert_eq!(
            text_only.entries[0].input_modalities,
            InputModalities::TextOnly
        );
        let unsupported = json!({
            "providers": {"p":{"type":"fake"}},
            "models": [{"id":"m","provider":"p","inputModalities":["text","image"]}]
        });
        assert!(parse_models_config(&unsupported)
            .unwrap_err()
            .contains("inputModalities image requires"));
        let decision = json!({
            "providers": {"decision":{"type":"openai","baseUrl":"https://example.test","apiKey":"fixture","model":"ordinary"}},
            "models": [{"id":"m","provider":"decision","inputModalities":["text","image"]}]
        });
        assert!(parse_models_config(&decision)
            .unwrap_err()
            .contains("inputModalities image requires"));
    }

    #[test]
    fn prompt_guidance_is_optional_trimmed_and_bounded() {
        let parsed =
            parse_models_config(&models_with_prompt_guidance(json!("  custom  "))).unwrap();
        assert_eq!(parsed.entries[0].prompt_guidance.as_deref(), Some("custom"));
        let multiline =
            parse_models_config(&models_with_prompt_guidance(json!("line1\n\tline2"))).unwrap();
        assert_eq!(
            multiline.entries[0].prompt_guidance.as_deref(),
            Some("line1\n\tline2")
        );
        for empty in [json!(""), json!("  \n\t "), Value::Null] {
            let parsed = parse_models_config(&models_with_prompt_guidance(empty)).unwrap();
            assert_eq!(parsed.entries[0].prompt_guidance, None);
        }
        let max =
            parse_models_config(&models_with_prompt_guidance(json!("x".repeat(4000)))).unwrap();
        assert_eq!(max.entries[0].prompt_guidance.as_ref().unwrap().len(), 4000);
        let absent = parse_models_config(&json!({
            "providers": {"p": {"type": "fake", "model": "gpt-6.3-astra"}},
            "models": [{"id": "m", "provider": "p"}]
        }))
        .unwrap();
        assert_eq!(absent.entries[0].prompt_guidance, None);
    }

    #[test]
    fn prompt_guidance_rejects_bad_values_with_the_fixed_error() {
        for bad in [
            json!(42),
            json!("a\u{0007}b"),
            json!("\u{000b}leading"),
            json!("x".repeat(4001)),
        ] {
            let error = parse_models_config(&models_with_prompt_guidance(bad)).unwrap_err();
            assert_eq!(
                error,
                "models[0].promptGuidance must be a string of at most 4000 characters"
            );
        }
    }
}
