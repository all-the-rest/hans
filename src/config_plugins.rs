//! Strict `plugins` config parser (issues #142, #143).
//!
//! Shape: `"plugins": { "<name>": { "enabled": <bool> } }`. Only plugins that
//! exist - native built-ins, embedded psychoscript sources, or `<name>.ps` in
//! the operator directory - are accepted; an unknown name, key or wrong type
//! is a startup error (same fail-closed conventions as the other blocks).
//! `enabled` is optional: absent means the manifest's `enabled_by_default`.

use crate::psycho_plugin::PluginLimits;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginsConfig {
    pub entries: BTreeMap<String, PluginEntryConfig>,
    /// Operator plugin directory (`<db dir>/plugins`), set by the config
    /// loader. `None` means embedded sources only.
    pub directory: Option<PathBuf>,
    /// Runtime limits shared by every psychoscript plugin invocation.
    pub limits: PluginLimits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginEntryConfig {
    pub enabled: Option<bool>,
}

impl PluginsConfig {
    pub fn is_enabled(&self, name: &str, enabled_by_default: bool) -> bool {
        self.entries
            .get(name)
            .and_then(|entry| entry.enabled)
            .unwrap_or(enabled_by_default)
    }
}

fn known(name: &str, directory: Option<&Path>) -> bool {
    crate::plugins::builtin_manifest(name).is_some()
        || crate::psycho_plugin::is_embedded(name)
        || directory.is_some_and(|dir| dir.join(format!("{name}.ps")).is_file())
}

pub fn parse_config(
    value: Option<&Value>,
    directory: Option<&Path>,
    limits: PluginLimits,
) -> Result<PluginsConfig, String> {
    let mut config = PluginsConfig {
        directory: directory.map(Path::to_path_buf),
        limits,
        ..PluginsConfig::default()
    };
    let Some(value) = value else {
        return Ok(config);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "plugins must be an object".to_string())?;
    for (name, entry) in object {
        if !known(name, directory) {
            return Err(format!("plugins.{name} is not a known plugin"));
        }
        let entry = entry
            .as_object()
            .ok_or_else(|| format!("plugins.{name} must be an object"))?;
        for key in entry.keys() {
            if key != "enabled" {
                return Err(format!("plugins.{name}.{key} is not a known key"));
            }
        }
        let enabled = match entry.get("enabled") {
            None => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => return Err(format!("plugins.{name}.enabled must be a boolean")),
        };
        config
            .entries
            .insert(name.clone(), PluginEntryConfig { enabled });
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: Option<&Value>) -> Result<PluginsConfig, String> {
        parse_config(value, None, PluginLimits::default())
    }

    #[test]
    fn absent_and_empty_blocks_are_the_default() {
        assert_eq!(parse(None).unwrap(), PluginsConfig::default());
        assert_eq!(parse(Some(&json!({}))).unwrap(), PluginsConfig::default());
    }

    #[test]
    fn strict_shape_rejects_unknown_names_keys_and_types() {
        for value in [
            json!(null),
            json!([]),
            json!({"not-a-plugin": {}}),
            json!({"not-a-plugin": {"enabled": false}}),
            json!({"not-a-plugin": "on"}),
        ] {
            assert!(parse(Some(&value)).is_err(), "must reject {value}");
        }
    }

    #[test]
    fn enabled_defaults_to_the_manifest_value_when_not_configured() {
        let empty = PluginsConfig::default();
        assert!(empty.is_enabled("p", true));
        assert!(!empty.is_enabled("p", false));
        let mut configured = PluginsConfig::default();
        configured.entries.insert(
            "p".to_string(),
            PluginEntryConfig {
                enabled: Some(false),
            },
        );
        assert!(!configured.is_enabled("p", true));
    }
}
