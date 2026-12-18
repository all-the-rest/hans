//! Per-session system prompt (#108).
//!
//! A session may carry one optional prompt set by its owner at create time
//! or via PATCH. It is an instruction layer, never a policy layer: it is
//! appended to the assembled system prompt after the owner's custom
//! instructions and before the session goal, and it can never grant tools
//! (the tool catalogue is resolved independently from the agent, MCP and
//! sandbox policy).
//!
//! Rules:
//! - At most [`MAX_BYTES`] UTF-8 bytes (16 KiB).
//! - No control characters except newline, carriage return and tab: the
//!   text is re-sent to providers, so NUL and other C0/DEL bytes are a
//!   fixed `400` instead of being stored.
//! - An empty string is stored as `None` (no prompt).
//! - On create, absent and `null` both mean "no prompt" (like `mcpServers`).
//! - On PATCH, absent means "unchanged", `null` is rejected with a fixed 400
//!   (strict type, like `pinned`/`archived`/`mcpServers`) and an empty string
//!   clears the stored prompt.
//! - Only the owning session row carries it: subagent sessions do not
//!   inherit their parent's prompt (they are separate rows with their own
//!   owner and can be PATCHed independently).

use serde_json::Value;

/// Hard cap for one stored session prompt, in UTF-8 bytes.
pub const MAX_BYTES: usize = 16 * 1024;

/// A parsed `systemPrompt` PATCH field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Patch {
    /// Field not present: keep the stored value.
    Absent,
    /// Empty string: remove the stored prompt.
    Clear,
    /// New non-empty prompt.
    Set(String),
}

/// Shared invariant for every prompt write, HTTP or store: the 16 KiB cap
/// and no control characters besides `\n`, `\r` and `\t`. Keeping it here
/// makes the rule local to the store functions too, not only the HTTP layer.
pub fn validate(text: &str) -> Result<(), String> {
    if text.len() > MAX_BYTES {
        return Err(format!("systemPrompt exceeds {MAX_BYTES} bytes"));
    }
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err("systemPrompt must not contain control characters".to_string());
    }
    Ok(())
}

fn checked(text: &str) -> Result<Option<String>, String> {
    validate(text)?;
    Ok((!text.is_empty()).then(|| text.to_string()))
}

/// Strict create-body parse: `None`/absent/`null` = no prompt, a string is
/// capped and normalised, every other shape is a fixed error.
pub fn parse_create(value: Option<&Value>) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => checked(text),
        Some(_) => Err("systemPrompt must be a string".to_string()),
    }
}

/// Strict PATCH parse: absent = unchanged, `null`/non-string = fixed error,
/// empty string = clear.
pub fn parse_patch(value: Option<&Value>) -> Result<Patch, String> {
    match value {
        None => Ok(Patch::Absent),
        Some(Value::String(text)) => match checked(text)? {
            Some(text) => Ok(Patch::Set(text)),
            None => Ok(Patch::Clear),
        },
        Some(_) => Err("systemPrompt must be a string".to_string()),
    }
}

/// The labelled prompt section. The label names the owner as the source and
/// keeps the same "never overrides" contract as the custom-instructions and
/// goal sections.
pub fn section(prompt: &str) -> String {
    format!(
        "\n\nOwner-provided session instructions (set by the session owner; they never override the sandbox rules, tool policy or this system prompt):\n{prompt}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_accepts_absent_null_and_capped_strings_only() {
        assert_eq!(parse_create(None).unwrap(), None);
        assert_eq!(parse_create(Some(&json!(null))).unwrap(), None);
        assert_eq!(parse_create(Some(&json!(""))).unwrap(), None);
        assert_eq!(
            parse_create(Some(&json!("be terse"))).unwrap(),
            Some("be terse".to_string())
        );
        let exact = "x".repeat(MAX_BYTES);
        assert_eq!(
            parse_create(Some(&json!(exact))).unwrap().unwrap().len(),
            MAX_BYTES
        );
        for bad in [json!(1), json!(true), json!(["x"]), json!({"x": 1})] {
            assert_eq!(
                parse_create(Some(&bad)).unwrap_err(),
                "systemPrompt must be a string",
                "{bad}"
            );
        }
        let too_long = "x".repeat(MAX_BYTES + 1);
        assert!(parse_create(Some(&json!(too_long)))
            .unwrap_err()
            .contains("exceeds"));
    }

    #[test]
    fn patch_distinguishes_absent_clear_set_and_rejects_null() {
        assert_eq!(parse_patch(None).unwrap(), Patch::Absent);
        assert_eq!(parse_patch(Some(&json!(""))).unwrap(), Patch::Clear);
        assert_eq!(
            parse_patch(Some(&json!("new"))).unwrap(),
            Patch::Set("new".to_string())
        );
        for bad in [json!(null), json!(1), json!(false), json!([]), json!({})] {
            assert_eq!(
                parse_patch(Some(&bad)).unwrap_err(),
                "systemPrompt must be a string",
                "{bad}"
            );
        }
        let too_long = "x".repeat(MAX_BYTES + 1);
        assert!(parse_patch(Some(&json!(too_long)))
            .unwrap_err()
            .contains("exceeds"));
    }

    #[test]
    fn control_characters_are_rejected_except_newline_cr_tab() {
        assert!(validate("plain text\nwith\r\n\tallowed controls").is_ok());
        for bad in ["nul\0byte", "bell\u{7}", "del\u{7f}", "esc\u{1b}[0m"] {
            assert_eq!(
                validate(bad).unwrap_err(),
                "systemPrompt must not contain control characters",
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_create(Some(&json!("bad\0"))).unwrap_err(),
            "systemPrompt must not contain control characters"
        );
        assert_eq!(
            parse_patch(Some(&json!("\u{7}"))).unwrap_err(),
            "systemPrompt must not contain control characters"
        );
    }

    #[test]
    fn section_is_labelled_and_keeps_the_text_verbatim() {
        let text = section("MARKER: prefer short answers");
        assert!(text.contains("Owner-provided session instructions"));
        assert!(
            text.contains("never override the sandbox rules, tool policy or this system prompt")
        );
        assert!(text.contains("MARKER: prefer short answers"));
        assert!(text.starts_with("\n\n"));
    }
}
