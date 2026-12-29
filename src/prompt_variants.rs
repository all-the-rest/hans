//! Model-specific prompt layers (#104, #125): additive text selected from the
//! model identity. A layer is appended below the shared Hans system prompt and
//! the agent addendum; it never replaces safety text or changes tools,
//! permissions or the sandbox policy.
//!
//! Selection is data-driven ([`LAYERS`]):
//!
//! 1. A non-blank `models[i].promptGuidance` operator override wins verbatim.
//! 2. Otherwise candidate ids are tried in order: upstream model id, then
//!    catalogue alias.
//! 3. For one candidate a layer matches when its provider is absent or equal
//!    to the provider kind (case-insensitive) and its family pattern is a
//!    case-insensitive substring of the candidate.
//! 4. The longest family pattern wins; on a tie a provider-specific layer
//!    beats a provider-agnostic one, then table order decides.
//! 5. No match (unknown model) returns an empty layer: the prompt stays
//!    byte-identical to the pre-#125 text.
//!
//! Case folding is ASCII-only (`to_ascii_lowercase`/`eq_ignore_ascii_case`):
//! model ids and provider kinds are ASCII in practice, so non-ASCII
//! characters compare exactly.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptFamily {
    Gpt,
    Claude,
    Kimi,
}

/// Model identity used for one layer selection. `provider` is the catalogue
/// provider kind (`openai`, `anthropic`, ...), not the operator-chosen name:
/// the kind is the stable protocol family, while names are free-form.
#[derive(Clone, Copy, Debug, Default)]
pub struct ModelSelector<'a> {
    pub provider: &'a str,
    pub model_id: &'a str,
    pub alias: &'a str,
    pub override_text: Option<&'a str>,
}

/// One row of model-specific text. An exact provider/model rule is expressed
/// as the full model id in `pattern` plus a `provider`; the longest-match rule
/// then ranks it above family heuristics.
///
/// Invariant: `pattern` is non-empty lowercase ASCII. [`best_in`] lowercases
/// only the candidate, so an uppercase pattern would silently never match.
struct LayerSpec {
    provider: Option<&'static str>,
    family: PromptFamily,
    pattern: &'static str,
    text: &'static str,
}

const GPT_GUIDANCE: &str = "Model guidance (GPT family): keep your final answer self-contained and lead with the outcome; do not use contrastive framing such as \"X, not Y\". Disclose decisions you made without explicit guidance and any flaws in your work in the final answer, not only in intermediate updates. When the user questions your work, re-evaluate the evidence instead of changing your answer just because they pushed back. Persist until the task is complete; stop only for a real blocker, a decision the user must make, or missing authorization.";

const CLAUDE_GUIDANCE: &str = "Model guidance (Claude family): match the surrounding comment density; add comments only where behavior is not obvious from the code, and never as a substitute for clear code. Keep edits small and preserve the existing structure and naming of the surrounding code.";

const KIMI_GUIDANCE: &str = "Model guidance (Kimi family): handle known lookups and brief checks yourself. If authorized delegation is available and the user or current scoped guidance requests it, delegate appropriately; once started, wait for its result rather than repeating the work. When unsure whether to delegate, do the work directly.";

// Provider-agnostic family rows only. No provider-specific text is wanted
// yet: an exact provider/model rule is added here (full model id in
// `pattern` plus `provider`) when the first one is. The provider-kind branch
// of `best_in` is covered by the local tables in the unit tests meanwhile.
const LAYERS: &[LayerSpec] = &[
    LayerSpec {
        provider: None,
        family: PromptFamily::Gpt,
        pattern: "gpt-",
        text: GPT_GUIDANCE,
    },
    LayerSpec {
        provider: None,
        family: PromptFamily::Claude,
        pattern: "claude",
        text: CLAUDE_GUIDANCE,
    },
    LayerSpec {
        provider: None,
        family: PromptFamily::Kimi,
        pattern: "kimi",
        text: KIMI_GUIDANCE,
    },
];

/// Rank one matching layer: longer patterns win, then provider-specific rows.
fn rank(layer: &LayerSpec) -> (usize, bool) {
    (layer.pattern.len(), layer.provider.is_some())
}

fn best_in<'a>(layers: &'a [LayerSpec], provider: &str, candidate: &str) -> Option<&'a LayerSpec> {
    let lower = candidate.to_ascii_lowercase();
    let mut best: Option<&LayerSpec> = None;
    for layer in layers {
        if !lower.contains(layer.pattern) {
            continue;
        }
        if let Some(wanted) = layer.provider {
            if !wanted.eq_ignore_ascii_case(provider) {
                continue;
            }
        }
        if best.is_none_or(|current| rank(layer) > rank(current)) {
            best = Some(layer);
        }
    }
    best
}

/// The model-specific layer for one step. Additive text only: the caller
/// appends it, nothing here can widen tools or permissions.
pub fn layer_text(selector: ModelSelector<'_>) -> String {
    if let Some(text) = selector.override_text {
        if !text.trim().is_empty() {
            return text.to_string();
        }
    }
    for candidate in [selector.model_id, selector.alias] {
        if candidate.is_empty() {
            continue;
        }
        if let Some(layer) = best_in(LAYERS, selector.provider, candidate) {
            return layer.text.to_string();
        }
    }
    String::new()
}

/// Family of one model id, independent of any provider. Kept as the public
/// family view over the same layer table.
pub fn family_for(model_id: &str) -> Option<PromptFamily> {
    best_in(LAYERS, "", model_id).map(|layer| layer.family)
}

/// Built-in layer text for a model id; empty when the family is unknown.
pub fn builtin_guidance(model_id: &str) -> &'static str {
    best_in(LAYERS, "", model_id)
        .map(|layer| layer.text)
        .unwrap_or("")
}

/// Provider-independent view used by the pre-#125 callers: override first,
/// then upstream id, then alias.
pub fn guidance(model_id: &str, alias: &str, override_text: Option<&str>) -> String {
    layer_text(ModelSelector {
        provider: "",
        model_id,
        alias,
        override_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROVIDER_LAYER: LayerSpec = LayerSpec {
        provider: Some("openai"),
        family: PromptFamily::Gpt,
        pattern: "gpt-6.3-astra",
        text: "Exact provider/model layer.",
    };

    #[test]
    fn table_patterns_are_lowercase_ascii() {
        // `best_in` lowercases only the candidate, so a pattern with uppercase
        // characters would never match. This locks the `LayerSpec` invariant
        // for the real table (local test tables are visible right here).
        for layer in LAYERS {
            assert!(!layer.pattern.is_empty());
            assert!(layer.pattern.is_ascii(), "{:?}", layer.pattern);
            assert_eq!(layer.pattern, layer.pattern.to_ascii_lowercase());
        }
    }

    #[test]
    fn selector_is_case_insensitive_and_longest_match_wins() {
        assert_eq!(family_for("GPT-6.3-ASTRA"), Some(PromptFamily::Gpt));
        assert_eq!(family_for("claude-sonnet-4-5"), Some(PromptFamily::Claude));
        assert_eq!(family_for("kimi-k2.6"), Some(PromptFamily::Kimi));
        assert_eq!(family_for("unknown-model"), None);
        assert_eq!(family_for(""), None);
        // A longer pattern in a local table wins over an earlier short one.
        let layers = [
            LayerSpec {
                provider: None,
                family: PromptFamily::Gpt,
                pattern: "gpt-",
                text: "short",
            },
            LayerSpec {
                provider: None,
                family: PromptFamily::Gpt,
                pattern: "gpt-6.3-astra",
                text: "long",
            },
        ];
        assert_eq!(
            best_in(&layers, "", "gpt-6.3-astra").map(|layer| layer.text),
            Some("long")
        );
    }

    #[test]
    fn provider_specific_exact_rule_beats_the_family_heuristic() {
        let layers = [
            LayerSpec {
                provider: None,
                family: PromptFamily::Gpt,
                pattern: "gpt-",
                text: "family",
            },
            PROVIDER_LAYER,
        ];
        // Same provider: the longer exact pattern wins.
        assert_eq!(
            best_in(&layers, "openai", "gpt-6.3-astra").map(|layer| layer.text),
            Some("Exact provider/model layer.")
        );
        // Other provider: the provider-specific row does not match.
        assert_eq!(
            best_in(&layers, "system-one", "gpt-6.3-astra").map(|layer| layer.text),
            Some("family")
        );
        // On an equal-length tie the provider-specific row wins.
        let tie = [
            LayerSpec {
                provider: None,
                family: PromptFamily::Gpt,
                pattern: "astra",
                text: "generic",
            },
            LayerSpec {
                provider: Some("openai"),
                family: PromptFamily::Gpt,
                pattern: "astra",
                text: "specific",
            },
        ];
        assert_eq!(
            best_in(&tie, "openai", "gpt-6.3-astra").map(|layer| layer.text),
            Some("specific")
        );
        assert_eq!(
            best_in(&tie, "other", "gpt-6.3-astra").map(|layer| layer.text),
            Some("generic")
        );
    }

    #[test]
    fn selection_prefers_override_then_upstream_then_alias() {
        let base = ModelSelector {
            provider: "openai",
            model_id: "gpt-6.3-astra",
            alias: "house-model",
            override_text: None,
        };
        assert_eq!(layer_text(base), GPT_GUIDANCE);
        // Operator override wins verbatim, including whitespace inside it.
        assert_eq!(
            layer_text(ModelSelector {
                override_text: Some("  custom layer  "),
                ..base
            }),
            "  custom layer  "
        );
        // Blank override falls back to the built-in layer.
        assert_eq!(
            layer_text(ModelSelector {
                override_text: Some("  "),
                ..base
            }),
            GPT_GUIDANCE
        );
        // Upstream id is tried before the alias.
        assert_eq!(
            layer_text(ModelSelector {
                model_id: "claude-sonnet-4-5",
                alias: "kimi-alias",
                ..base
            }),
            CLAUDE_GUIDANCE
        );
        // Unknown upstream id falls back to the alias.
        assert_eq!(
            layer_text(ModelSelector {
                model_id: "unknown",
                alias: "my-kimi-alias",
                ..base
            }),
            KIMI_GUIDANCE
        );
        // Unknown model: empty layer, the shared prompt stays unchanged.
        assert_eq!(
            layer_text(ModelSelector {
                model_id: "unknown",
                alias: "also-unknown",
                ..base
            }),
            ""
        );
    }

    #[test]
    fn legacy_guidance_wrapper_keeps_the_104_results() {
        assert_eq!(guidance("gpt-6.3-astra", "alias", None), GPT_GUIDANCE);
        assert_eq!(
            guidance("unknown", "my-claude-alias", None),
            CLAUDE_GUIDANCE
        );
        assert_eq!(guidance("unknown", "alias", None), "");
        assert_eq!(
            guidance("gpt-6.3-astra", "alias", Some("custom guidance")),
            "custom guidance"
        );
        assert_eq!(
            guidance("gpt-6.3-astra", "alias", Some("  ")),
            GPT_GUIDANCE,
            "empty override falls back to the built-in guidance"
        );
        assert_eq!(builtin_guidance("mystery-model"), "");
    }
}
