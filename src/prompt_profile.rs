//! Restart-only, operator-owned authored prompt layers. No session or tool input
//! enters this configuration. Order is declaration order; provenance is fixed
//! to the installation operator, and appending never grants a capability.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_LAYER_BYTES: usize = 8 * 1024;
const MAX_PROFILE_BYTES: usize = 32 * 1024;
const MAX_APPEND_LAYERS: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PromptProfile {
    product_name: Option<String>,
    base: Base,
    append: Vec<AppendLayer>,
    role_overrides: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
enum Base {
    #[default]
    Inherit,
    Replace {
        text: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AppendLayer {
    id: String,
    text: String,
    // Empty role scope is not silently interpreted as all roles. Omit for all.
    #[serde(default)]
    roles: Option<Vec<String>>,
}

fn valid_text(text: &str, max: usize, single_line: bool) -> bool {
    !text.trim().is_empty()
        && text.len() <= max
        && !text.chars().any(|c| {
            (c.is_control() && (single_line || !matches!(c, '\n' | '\t')))
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                || (single_line && matches!(c, '\u{2028}' | '\u{2029}'))
        })
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

impl PromptProfile {
    pub fn parse(raw: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        // Serde's derived struct deserializer accepts positional sequences too.
        // Validate that the profile, base, and each append layer have named
        // fields before examining whether a role scope was explicitly supplied.
        if !raw.is_object()
            || raw.get("base").is_some_and(|base| !base.is_object())
            || raw
                .get("append")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|layers| layers.iter().any(|layer| !layer.is_object()))
        {
            return Err("agent.promptProfile has invalid shape".into());
        }
        if raw
            .get("base")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|base| {
                base.get("mode").and_then(serde_json::Value::as_str) == Some("inherit")
                    && base.len() != 1
            })
        {
            return Err("agent.promptProfile has invalid shape".into());
        }
        // An explicitly null field must not silently broaden an append scope.
        if raw
            .get("productName")
            .is_some_and(serde_json::Value::is_null)
            || raw
                .get("append")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|layers| {
                    layers
                        .iter()
                        .any(|layer| layer.get("roles").is_some_and(serde_json::Value::is_null))
                })
        {
            return Err("agent.promptProfile has invalid shape".into());
        }
        // Fixed errors avoid logging authored content or unknown field names.
        let profile: Self = serde_json::from_value(raw.clone())
            .map_err(|_| "agent.promptProfile has invalid shape")?;
        profile.validate()?;
        Ok(profile)
    }

    fn validate(&self) -> Result<(), String> {
        let fail = || {
            "agent.promptProfile exceeds limits or contains invalid text, role, or layer ID"
                .to_string()
        };
        let mut bytes = 0usize;
        if let Some(name) = &self.product_name {
            if !valid_text(name, 128, true) || name.trim() != name {
                return Err(fail());
            }
            bytes += name.len();
        }
        let mut add_text = |text: &str| {
            if !valid_text(text, MAX_LAYER_BYTES, false) {
                return Err(fail());
            }
            bytes += text.len();
            Ok(())
        };
        if let Base::Replace { text } = &self.base {
            add_text(text)?;
        }
        for (role, text) in &self.role_overrides {
            if !crate::agents::is_valid(role) {
                return Err(fail());
            }
            add_text(text)?;
        }
        if self.append.len() > MAX_APPEND_LAYERS {
            return Err(fail());
        }
        let mut ids = BTreeSet::new();
        for layer in &self.append {
            if !valid_id(&layer.id) || !ids.insert(layer.id.as_str()) {
                return Err(fail());
            }
            if let Some(roles) = &layer.roles {
                let set: BTreeSet<_> = roles.iter().collect();
                if roles.is_empty()
                    || roles.len() != set.len()
                    || roles.iter().any(|r| !crate::agents::is_valid(r))
                {
                    return Err(fail());
                }
            }
            add_text(&layer.text)?;
        }
        if bytes > MAX_PROFILE_BYTES {
            return Err(fail());
        }
        Ok(())
    }

    /// Stable content identity for an installation profile. Not a permission
    /// token; not stored in transcript or sent to a provider. The full rendered
    /// system message is still compared by the existing compaction guard.
    pub fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("profile contains only serializable fields");
        format!("{:x}", Sha256::digest(bytes))
    }

    pub(crate) fn product_name(&self) -> &str {
        self.product_name.as_deref().unwrap_or("Hans")
    }

    pub(crate) fn replacement(&self) -> Option<&str> {
        match &self.base {
            Base::Inherit => None,
            Base::Replace { text } => Some(text),
        }
    }

    /// Replacement removes inherited authored coding tone, unless the
    /// operator explicitly supplies an authored role narrative.
    pub(crate) fn role_text<'a>(&'a self, role: &'a crate::agents::AgentSpec) -> Option<&'a str> {
        self.role_overrides
            .get(role.id)
            .map(String::as_str)
            .or_else(|| {
                if self.replacement().is_some() {
                    None
                } else {
                    Some(role.prompt)
                }
            })
    }

    pub(crate) fn append_for<'a>(
        &'a self,
        role: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.append
            .iter()
            .filter(move |layer| {
                layer
                    .roles
                    .as_ref()
                    .is_none_or(|roles| roles.iter().any(|r| r == role))
            })
            .map(|layer| (layer.id.as_str(), layer.text.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tear_pbt::prelude::*;

    #[tear_pbt::test]
    fn named_fields_are_required_for_profiles_and_append_layers() {
        property(
            (gens::u32_range(0..=9), gens::u32_range(0..=15)),
            |cx, (shape, suffix)| {
                cx.collect("prompt-profile-named-fields");
                let id = format!("layer{suffix}");
                let value = match shape {
                    0 => json!([]),
                    1 => json!({"append":[[id,"guide",null]]}),
                    2 => json!({"append":[[id,"guide",["plan"]]]}),
                    3 => json!({"append":[{"id":id,"text":"guide","roles":null}]}),
                    4 => json!({"append":[{"id":id,"text":"guide"}]}),
                    5 => json!({"base":[]}),
                    6 => json!({"base":["inherit"]}),
                    7 => json!({"base":["replace","guide"]}),
                    8 => json!({"base":null}),
                    _ => json!({"base":{"mode":"inherit"},"append":[{"id":id,"text":"guide"}]}),
                };
                let parsed = PromptProfile::parse(Some(&value));
                prop_assert_eq!(parsed.is_ok(), shape == 4 || shape == 9);
                if let Ok(profile) = parsed {
                    prop_assert_eq!(
                        profile.append_for("general").collect::<Vec<_>>(),
                        vec![(id.as_str(), "guide")]
                    );
                    prop_assert_eq!(
                        profile.append_for("plan").collect::<Vec<_>>(),
                        vec![(id.as_str(), "guide")]
                    );
                }
            },
        )
        .check();
    }

    #[test]
    fn strict_profile_config_and_revision() {
        for invalid in [
            json!(null),
            json!([]),
            json!("profile"),
            json!({"append":[["sample","Example guidance",null]]}),
            json!({"append":[["sample","Example guidance"]]}),
            json!({"append":[null]}),
            json!({"append":[42]}),
            json!({"base":[]}),
            json!({"base":["inherit"]}),
            json!({"base":["replace","guide"]}),
            json!({"base":null}),
            json!({"base":{"mode":"arbitrary"}}),
            json!({"base":{"mode":"inherit","text":"ignored"}}),
            json!({"base":{"mode":"replace","text":"   "}}),
            json!({"productName":"foo\nbar"}),
            json!({"productName":"foo\u{2028}bar"}),
            json!({"productName":null}),
            json!({"append":[{"id":"app","text":"x","roles":null}]}),
            json!({"roleOverrides":{"missing":"role"}}),
            json!({"append":[{"id":"core evil","text":"x"}]}),
            json!({"append":[{"id":"dupe","text":"x"},{"id":"dupe","text":"y"}]}),
            json!({"append":[{"id":"app","text":"x","roles":[]}]}),
            json!({"append":[{"id":"app","text":"x","roles":["general","general"]}]}),
            json!({"append":[{"id":"app","text":"x","roles":["missing"]}]}),
            json!({"append":[{"id":"app","text":"x","scope":"tenant:other"}]}),
            json!({"base":{"mode":"replace","text":"x".repeat(MAX_LAYER_BYTES+1)}}),
            json!({"append":(0..5).map(|i|json!({"id":format!("a{i}"),"text":"x".repeat(MAX_LAYER_BYTES)})).collect::<Vec<_>>()}),
            json!({"append":(0..17).map(|i|json!({"id":format!("a{i}"),"text":"x"})).collect::<Vec<_>>()}),
        ] {
            assert!(
                PromptProfile::parse(Some(&invalid)).is_err(),
                "unexpected accepted invalid profile"
            );
        }
        let baseline = PromptProfile::parse(None).unwrap();
        assert_eq!(
            baseline.fingerprint(),
            PromptProfile::parse(Some(&json!({})))
                .unwrap()
                .fingerprint()
        );
        assert_eq!(
            PromptProfile::parse(Some(&json!({"base":{"mode":"replace","text":"guide"}})))
                .unwrap()
                .replacement(),
            Some("guide")
        );
        let profile = PromptProfile::parse(Some(&json!({"productName":"OpenChat","append":[{"id":"one","text":"One"},{"id":"two","text":"Two","roles":["plan"]}]}))).unwrap();
        assert_ne!(profile.fingerprint(), baseline.fingerprint());
        assert_eq!(
            profile.append_for("general").collect::<Vec<_>>(),
            vec![("one", "One")]
        );
        assert_eq!(
            profile.append_for("plan").collect::<Vec<_>>(),
            vec![("one", "One"), ("two", "Two")]
        );
    }
}
