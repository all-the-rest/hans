//! Model-family prompt guidance (#104): a short, additive paragraph appended
//! below the shared Hans system prompt and agent addendum. It never replaces
//! safety text or changes tools, permissions or the sandbox policy.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptFamily {
    Gpt,
    Claude,
    Kimi,
}

/// Case-insensitive substring patterns over the model id or catalogue alias.
/// Longest matching pattern wins; table order breaks ties.
const FAMILIES: &[(&str, PromptFamily)] = &[
    ("gpt-", PromptFamily::Gpt),
    ("claude", PromptFamily::Claude),
    ("kimi", PromptFamily::Kimi),
];

const GPT_GUIDANCE: &str = "Model guidance (GPT family): keep your final answer self-contained and lead with the outcome; do not use contrastive framing such as \"X, not Y\". Disclose decisions you made without explicit guidance and any flaws in your work in the final answer, not only in intermediate updates. When the user questions your work, re-evaluate the evidence instead of changing your answer just because they pushed back. Persist until the task is complete; stop only for a real blocker, a decision the user must make, or missing authorization.";

const CLAUDE_GUIDANCE: &str = "Model guidance (Claude family): match the surrounding comment density; add comments only where behavior is not obvious from the code, and never as a substitute for clear code. Keep edits small and preserve the existing structure and naming of the surrounding code.";

const KIMI_GUIDANCE: &str = "Model guidance (Kimi family): handle known lookups and brief checks yourself unless the user or an AGENTS.md/skill instruction asks for a subagent. Once you start a subagent, wait for its result instead of repeating the work yourself. When unsure whether to delegate, do the work directly.";

fn builtin_for(family: PromptFamily) -> &'static str {
    match family {
        PromptFamily::Gpt => GPT_GUIDANCE,
        PromptFamily::Claude => CLAUDE_GUIDANCE,
        PromptFamily::Kimi => KIMI_GUIDANCE,
    }
}

/// Select the built-in family for one model id. Substring match,
/// case-insensitive, longest matching pattern wins, first table entry on tie.
pub fn family_for(model_id: &str) -> Option<PromptFamily> {
    let lower = model_id.to_ascii_lowercase();
    let mut best: Option<(usize, PromptFamily)> = None;
    for (pattern, family) in FAMILIES {
        if !lower.contains(pattern) {
            continue;
        }
        if best.is_none_or(|(length, _)| pattern.len() > length) {
            best = Some((pattern.len(), *family));
        }
    }
    best.map(|(_, family)| family)
}

/// Built-in guidance for a model id; empty when the family is unknown.
pub fn builtin_guidance(model_id: &str) -> &'static str {
    family_for(model_id).map(builtin_for).unwrap_or("")
}

/// Effective guidance for a step: a non-empty operator override replaces the
/// built-in text; otherwise the upstream model id is matched first and the
/// catalogue alias second; an unknown model gets no guidance.
pub fn guidance(model_id: &str, alias: &str, override_text: Option<&str>) -> String {
    if let Some(text) = override_text {
        if !text.trim().is_empty() {
            return text.to_string();
        }
    }
    let builtin = builtin_guidance(model_id);
    if !builtin.is_empty() {
        return builtin.to_string();
    }
    builtin_guidance(alias).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_is_case_insensitive_and_longest_match_wins() {
        assert_eq!(family_for("GPT-6.3-ASTRA"), Some(PromptFamily::Gpt));
        assert_eq!(family_for("claude-sonnet-4-5"), Some(PromptFamily::Claude));
        assert_eq!(family_for("kimi-k2.6"), Some(PromptFamily::Kimi));
        assert_eq!(family_for("unknown-model"), None);
        assert_eq!(family_for(""), None);
        // A longer pattern in a local table wins over an earlier short one.
        let patterns = ["gpt-", "gpt-6.3-astra"];
        let lower = "gpt-6.3-astra";
        let mut best: Option<(usize, &str)> = None;
        for pattern in patterns {
            if lower.contains(pattern) && best.is_none_or(|(length, _)| pattern.len() > length) {
                best = Some((pattern.len(), pattern));
            }
        }
        assert_eq!(best.map(|(_, pattern)| pattern), Some("gpt-6.3-astra"));
    }

    #[test]
    fn guidance_uses_override_model_then_alias_and_empty_fallback() {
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
