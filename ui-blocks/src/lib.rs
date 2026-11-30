//! Typed UI blocks for Hans: one wire format, three renderers.
//!
//! The server derives or accepts these blocks; the Rune clients (desktop and
//! web) and the OpenTUI client interpret them natively. A block is a tagged
//! JSON object (`"kind": "tool"`, `"kind": "subagent"`, …). Keeping the schema
//! in a tiny dependency-free crate lets both Rust sides agree on it, while the
//! TUI has a matching `blocks.js` parser and tests.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Bump when the wire format changes in a way renderers must know about.
pub const SCHEMA_VERSION: u32 = 1;

/// Guardrails for model-supplied `ui` messages. Renderers must stay responsive
/// even when a model asks for too much.
pub const MAX_BLOCKS: usize = 64;
pub const MAX_TEXT_LEN: usize = 8_000;
pub const MAX_OPTIONS: usize = 8;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    #[default]
    Running,
    Done,
    Error,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStyle {
    #[default]
    Quiet,
    Primary,
    Danger,
}

/// A citation attached to prose. `url` must be http(s); the renderer shows
/// `label` as a small numbered chip and can reveal `quote` on activation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Source {
    pub label: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub label: String,
    #[serde(default)]
    pub status: Status,
}

/// A button. With `url` it opens a link; otherwise `value` is sent as a normal
/// user message to the current session (so the existing API handles auth,
/// ownership, rate limits and the audit log).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub style: ActionStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Block {
    /// Prose with optional sources. Renderers apply their own light markdown
    /// (headings, bullets, inline code, fenced code) on top of plain text.
    Text {
        #[serde(default)]
        text: String,
        #[serde(default)]
        sources: Vec<Source>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        language: Option<String>,
    },
    /// One tool invocation: name, arguments, status, result.
    Tool {
        #[serde(default)]
        id: String,
        name: String,
        #[serde(default)]
        arguments: Value,
        #[serde(default)]
        status: Status,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
    },
    /// A delegated session. Activating the card jumps into that session.
    Subagent {
        #[serde(default)]
        session_id: String,
        #[serde(default)]
        agent: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        status: Status,
        #[serde(default)]
        depth: usize,
    },
    /// A step list with a progress bar; `current` is 1-based (0 = none).
    Progress {
        #[serde(default)]
        id: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        steps: Vec<Step>,
        #[serde(default)]
        current: usize,
        #[serde(default)]
        total: usize,
    },
    /// Interactive choices rendered as real buttons in every UI.
    Actions {
        #[serde(default)]
        id: String,
        #[serde(default)]
        prompt: String,
        #[serde(default)]
        options: Vec<Action>,
    },
    /// An interactive little program. Rune and TUI render an activation card
    /// that opens `src`; a DOM host may embed it later. No JS is evaluated by
    /// the server, the terminal or the canvas renderer.
    Applet {
        #[serde(default)]
        id: String,
        title: String,
        src: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<String>,
    },
}

impl Block {
    /// Stable key for element trees and for replacing streamed blocks.
    pub fn key(&self) -> &str {
        match self {
            Block::Text { .. } => "text",
            Block::Tool { id, .. } => id,
            Block::Subagent { session_id, .. } => session_id,
            Block::Progress { id, .. } => id,
            Block::Actions { id, .. } => id,
            Block::Applet { id, .. } => id,
        }
    }

    pub fn title(&self) -> String {
        match self {
            Block::Text { .. } => "Text".into(),
            Block::Tool { name, .. } => name.clone(),
            Block::Subagent {
                agent, description, ..
            } => {
                if description.is_empty() {
                    agent.clone()
                } else {
                    description.clone()
                }
            }
            Block::Progress { label, .. } => label.clone(),
            Block::Actions { prompt, .. } => prompt.clone(),
            Block::Applet { title, .. } => title.clone(),
        }
    }
}

fn safe_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validate model-supplied blocks before storing or emitting them. Errors are
/// returned to the tool caller so the model can correct its payload.
pub fn validate_blocks(blocks: &[Block]) -> Result<(), String> {
    if blocks.is_empty() {
        return Err("blocks must not be empty".into());
    }
    if blocks.len() > MAX_BLOCKS {
        return Err(format!("too many blocks (max {MAX_BLOCKS})"));
    }
    for block in blocks {
        match block {
            Block::Text { text, sources, .. } => {
                if text.len() > MAX_TEXT_LEN {
                    return Err(format!("text too long (max {MAX_TEXT_LEN} bytes)"));
                }
                for source in sources {
                    if source.label.is_empty() || !safe_url(&source.url) {
                        return Err("source needs a label and an http(s) url".into());
                    }
                }
            }
            Block::Tool {
                name,
                output,
                arguments,
                ..
            } => {
                if name.is_empty() {
                    return Err("tool name is required".into());
                }
                if arguments.to_string().len() > MAX_TEXT_LEN {
                    return Err("tool arguments too long".into());
                }
                if output
                    .as_deref()
                    .is_some_and(|out| out.len() > MAX_TEXT_LEN)
                {
                    return Err("tool output too long".into());
                }
            }
            Block::Subagent { session_id, .. } => {
                if session_id.is_empty() {
                    return Err("subagent session_id is required".into());
                }
            }
            Block::Progress { steps, .. } => {
                if steps.is_empty() || steps.len() > MAX_BLOCKS {
                    return Err("progress needs 1..=64 steps".into());
                }
                for step in steps {
                    if step.label.is_empty() {
                        return Err("progress step label is required".into());
                    }
                }
            }
            Block::Actions { options, .. } => {
                if options.is_empty() || options.len() > MAX_OPTIONS {
                    return Err(format!("actions need 1..={MAX_OPTIONS} options"));
                }
                let mut ids = std::collections::HashSet::new();
                for option in options {
                    if option.id.is_empty() || option.label.is_empty() {
                        return Err("action id and label are required".into());
                    }
                    if !ids.insert(&option.id) {
                        return Err(format!("duplicate action id: {}", option.id));
                    }
                    if option.value.is_empty() && option.url.is_none() {
                        return Err("action needs a value or a url".into());
                    }
                    if let Some(url) = &option.url {
                        if !safe_url(url) {
                            return Err("action url must be http(s)".into());
                        }
                    }
                }
            }
            Block::Applet { title, src, .. } => {
                if title.is_empty() || !safe_url(src) {
                    return Err("applet needs a title and an http(s) src".into());
                }
            }
        }
    }
    Ok(())
}

/// Parse and validate a model-supplied JSON array of blocks.
pub fn parse_blocks(value: &Value) -> Result<Vec<Block>, String> {
    let blocks: Vec<Block> = serde_json::from_value(value.clone())
        .map_err(|error| format!("invalid blocks: {error}"))?;
    validate_blocks(&blocks)?;
    Ok(blocks)
}

/// A read-only view of one tool call, so this crate never needs to know the
/// server's `db::ToolCall` type.
pub struct ToolCallRef<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub arguments: &'a Value,
}

/// Pull `[label](https://url)` links out of prose into citation chips. The
/// prose keeps the label; renderers show the source as an interactive chip.
pub fn text_with_sources(content: &str) -> Block {
    let mut sources = Vec::new();
    let mut text = String::with_capacity(content.len());
    let bytes = content.as_bytes();
    let mut at = 0;
    while let Some(relative) = content[at..].find('[') {
        let start = at + relative;
        let Some(close) = content[start..].find(']') else {
            break;
        };
        let close = start + close;
        let Some(open) = content[close..].find("(http") else {
            break;
        };
        let open = close + open + 1;
        let Some(end) = content[open..].find(')') else {
            break;
        };
        let end = open + end;
        let label = &content[start + 1..close];
        let url = &content[open..end];
        if safe_url(url) {
            sources.push(Source {
                label: label.to_string(),
                url: url.to_string(),
                quote: None,
            });
            text.push_str(&content[at..start]);
            text.push_str(label);
            at = end + 1;
        } else {
            text.push_str(&content[at..=start]);
            at = start + 1;
        }
    }
    if at < bytes.len() {
        text.push_str(&content[at..]);
    }
    Block::Text {
        text,
        sources,
        language: None,
    }
}

/// Derive blocks for one stored message. `role: "ui"` carries a JSON array of
/// blocks in `content`; tool results become a status card and tool calls a
/// pending card. Classic prose becomes a text block with source chips.
pub fn blocks_for_message(
    role: &str,
    content: &str,
    calls: &[ToolCallRef<'_>],
    tool_call_id: Option<&str>,
    name: Option<&str>,
) -> Option<Vec<Block>> {
    if role == "ui" {
        let value = serde_json::from_str::<Value>(content).ok()?;
        return parse_blocks(&value).ok();
    }
    if role == "tool" {
        // The `ui` tool's widgets live in their own `role: "ui"` message; its
        // tool-result row is only a confirmation for the model.
        if name == Some("ui") {
            return None;
        }
        let failed = content.starts_with("Error:");
        return Some(vec![Block::Tool {
            id: tool_call_id.unwrap_or("tool").to_string(),
            name: name.unwrap_or("tool").to_string(),
            arguments: Value::Null,
            status: if failed { Status::Error } else { Status::Done },
            output: Some(content.to_string()),
            duration_ms: None,
        }]);
    }
    let mut blocks = Vec::new();
    if !content.is_empty() {
        blocks.push(text_with_sources(content));
    }
    for call in calls {
        // The `ui` tool's blocks live in their own `role: "ui"` message.
        if call.name == "ui" {
            continue;
        }
        blocks.push(Block::Tool {
            id: call.id.to_string(),
            name: call.name.to_string(),
            arguments: call.arguments.clone(),
            status: Status::Pending,
            output: None,
            duration_ms: None,
        });
    }
    (!blocks.is_empty()).then_some(blocks)
}

/// Promote finished `task` tool calls into interactive subagent cards. The
/// tool result embeds the child session id, which is what the card needs to
/// jump straight into it.
pub fn finalize_blocks(blocks: &mut [Block]) {
    for block in blocks.iter_mut() {
        let Block::Tool {
            name,
            arguments,
            status,
            output,
            ..
        } = block
        else {
            continue;
        };
        if name != "task" {
            continue;
        }
        let output = output.as_deref().unwrap_or("");
        let Some(session_id) = output
            .split_whitespace()
            .map(|word| word.trim_end_matches(['.', ',', ')']))
            .find(|word| word.starts_with("ses_") && word.len() > 8)
        else {
            continue;
        };
        // Tool-result rows carry arguments only in the paired call message, so
        // fall back to the human-readable result text.
        let agent = arguments
            .get("agent")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                output
                    .split_once(") ")
                    .and_then(|(head, _)| head.rsplit_once('('))
                    .map(|(_, agent)| agent.to_string())
            })
            .unwrap_or_else(|| "general".to_string());
        let description = arguments
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                output
                    .strip_prefix("Subagent '")
                    .and_then(|rest| rest.split_once("' ("))
                    .map(|(description, _)| description.to_string())
            })
            .unwrap_or_else(|| "subagent".to_string());
        *block = Block::Subagent {
            session_id: session_id.to_string(),
            agent,
            description,
            status: *status,
            depth: 1,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_all_kinds() {
        let blocks = vec![
            Block::Text {
                text: "see [docs](https://example.test/docs)".into(),
                sources: vec![Source {
                    label: "docs".into(),
                    url: "https://example.test/docs".into(),
                    quote: Some("a quote".into()),
                }],
                language: None,
            },
            Block::Tool {
                id: "call_1".into(),
                name: "shell".into(),
                arguments: json!({"command": "ls"}),
                status: Status::Done,
                output: Some("ok".into()),
                duration_ms: Some(12),
            },
            Block::Subagent {
                session_id: "ses_child".into(),
                agent: "build".into(),
                description: "inspect".into(),
                status: Status::Running,
                depth: 1,
            },
            Block::Progress {
                id: "p1".into(),
                label: "Working".into(),
                steps: vec![Step {
                    label: "read".into(),
                    status: Status::Done,
                }],
                current: 1,
                total: 1,
            },
            Block::Actions {
                id: "a1".into(),
                prompt: "Continue?".into(),
                options: vec![Action {
                    id: "yes".into(),
                    label: "Yes".into(),
                    value: "yes".into(),
                    style: ActionStyle::Primary,
                    url: None,
                }],
            },
            Block::Applet {
                id: "app1".into(),
                title: "Explorer".into(),
                src: "https://example.test/app".into(),
                height: Some(320),
                fallback: None,
            },
        ];
        let value = serde_json::to_value(&blocks).unwrap();
        assert_eq!(value[0]["kind"], "text");
        assert_eq!(value[1]["kind"], "tool");
        assert_eq!(value[5]["kind"], "applet");
        assert_eq!(parse_blocks(&value).unwrap(), blocks);
    }

    #[test]
    fn derives_blocks_from_stored_messages() {
        let call = ToolCallRef {
            id: "c1",
            name: "read_file",
            arguments: &json!({"path": "a.rs"}),
        };
        let blocks = blocks_for_message(
            "assistant",
            "see [docs](https://example.test)",
            &[call],
            None,
            None,
        )
        .unwrap();
        assert_eq!(blocks.len(), 2);
        assert!(matches!(blocks[0], Block::Text { ref sources, .. } if sources.len() == 1));
        assert!(matches!(
            blocks[1],
            Block::Tool {
                status: Status::Pending,
                ..
            }
        ));

        let ui = json!([{"kind":"actions","id":"a","prompt":"?","options":[{"id":"go","label":"Go","value":"go"}]}]);
        let stored = blocks_for_message("ui", &ui.to_string(), &[], None, None).unwrap();
        assert!(matches!(stored[0], Block::Actions { .. }));

        let result =
            blocks_for_message("tool", "Error: denied", &[], Some("c1"), Some("shell")).unwrap();
        assert!(matches!(
            result[0],
            Block::Tool {
                status: Status::Error,
                ..
            }
        ));
        assert!(blocks_for_message("assistant", "", &[], None, None).is_none());
    }

    #[test]
    fn task_results_become_subagent_cards() {
        let mut blocks = vec![Block::Tool {
            id: "c2".into(),
            name: "task".into(),
            arguments: json!({"agent": "build", "description": "inspect"}),
            status: Status::Done,
            output: Some(
                "Subagent 'inspect' (build) finished in session ses_abc123def.\n\nok".into(),
            ),
            duration_ms: None,
        }];
        finalize_blocks(&mut blocks);
        match &blocks[0] {
            Block::Subagent {
                session_id,
                agent,
                description,
                status,
                depth,
            } => {
                assert_eq!(session_id, "ses_abc123def");
                assert_eq!(agent, "build");
                assert_eq!(description, "inspect");
                assert_eq!(*status, Status::Done);
                assert_eq!(*depth, 1);
            }
            other => panic!("expected subagent, got {other:?}"),
        }
    }

    #[test]
    fn validation_rejects_unsafe_urls_and_empty_actions() {
        let bad = json!([{"kind":"applet","title":"x","src":"javascript:alert(1)"}]);
        assert!(parse_blocks(&bad).is_err());
        let bad = json!([{"kind":"actions","prompt":"?","options":[{"id":"x","label":"X"}]}]);
        assert!(parse_blocks(&bad).is_err());
    }
}
