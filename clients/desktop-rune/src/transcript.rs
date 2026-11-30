//! Session rows and transcript flattening for the shared Rune view.

use std::collections::{HashMap, HashSet};

use ui_blocks::{self, Block, ToolCallRef};

use crate::model::{SessionDetail, SessionSummary, truncate};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    User,
    Assistant,
    Tool,
    Error,
    Note,
}

pub struct Line {
    pub kind: Kind,
    pub text: String,
}

#[derive(Clone)]
pub struct Row {
    pub id: String,
    pub title: String,
    pub agent: String,
    pub depth: usize,
}

/// Indent child sessions under their parent; orphans/roots come first, newest
/// root first. Subagents are ordinary sessions with a `parentId`.
pub fn build_rows(sessions: &[SessionSummary]) -> Vec<Row> {
    let mut by_parent: HashMap<String, Vec<&SessionSummary>> = HashMap::new();
    let mut roots: Vec<&SessionSummary> = Vec::new();
    for session in sessions {
        match session.parent_id.as_deref() {
            Some(parent) => by_parent
                .entry(parent.to_string())
                .or_default()
                .push(session),
            None => roots.push(session),
        }
    }
    roots.sort_by_key(|session| std::cmp::Reverse(session.updated_at));
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    fn walk(
        session: &SessionSummary,
        depth: usize,
        by_parent: &HashMap<String, Vec<&SessionSummary>>,
        seen: &mut HashSet<String>,
        rows: &mut Vec<Row>,
    ) {
        if !seen.insert(session.id.clone()) {
            return;
        }
        rows.push(Row {
            id: session.id.clone(),
            title: if session.title.is_empty() {
                "Untitled session".to_string()
            } else {
                session.title.clone()
            },
            agent: if session.agent.is_empty() {
                "general".to_string()
            } else {
                session.agent.clone()
            },
            depth,
        });
        for child in by_parent.get(&session.id).into_iter().flatten() {
            walk(child, depth + 1, by_parent, seen, rows);
        }
    }
    for root in roots {
        walk(root, 0, &by_parent, &mut seen, &mut rows);
    }
    for session in sessions {
        if !seen.contains(&session.id) {
            walk(session, 1, &by_parent, &mut seen, &mut rows);
        }
    }
    rows
}

/// Flatten a transcript into the coloured lines drawn by `main_pane`.
pub fn to_lines(detail: &SessionDetail) -> Vec<Line> {
    let mut lines = vec![Line {
        kind: Kind::Note,
        text: format!(
            "agent: {} · {} messages",
            if detail.agent.is_empty() {
                "general"
            } else {
                &detail.agent
            },
            detail.messages.len()
        ),
    }];
    for message in &detail.messages {
        match message.role.as_str() {
            "user" => lines.push(Line {
                kind: Kind::User,
                text: format!("you: {}", truncate(&message.content, 2000)),
            }),
            "assistant" => {
                if !message.content.is_empty() {
                    lines.push(Line {
                        kind: Kind::Assistant,
                        text: truncate(&message.content, 4000),
                    });
                }
                for call in message.tool_calls.iter().flatten() {
                    lines.push(Line {
                        kind: Kind::Tool,
                        text: format!(
                            "⚙ {} {}",
                            call.name,
                            truncate(&call.arguments.to_string(), 300)
                        ),
                    });
                }
            }
            "tool" => {
                let failed = message.content.starts_with("Error:");
                lines.push(Line {
                    kind: if failed { Kind::Error } else { Kind::Tool },
                    text: format!(
                        "↳ {}: {}",
                        message.name.as_deref().unwrap_or("tool"),
                        truncate(&message.content, 1500)
                    ),
                });
            }
            _ => {}
        }
    }
    lines
}

/// Typed blocks for one transcript. The server now sends `blocks` on messages;
/// for older rows we derive the same widgets from role/content/tool_calls, so
/// every client renders the same card layout without a migration.
pub fn to_blocks(detail: &SessionDetail) -> Vec<Block> {
    let mut blocks = vec![Block::Text {
        text: format!(
            "agent: {} · {} messages",
            if detail.agent.is_empty() {
                "general"
            } else {
                &detail.agent
            },
            detail.messages.len()
        ),
        sources: Vec::new(),
        language: None,
    }];
    for message in &detail.messages {
        if let Some(supplied) = &message.blocks {
            for block in supplied {
                // Model-supplied prose may still contain inline markdown links;
                // turn them into interactive citation chips like derived prose.
                if let Block::Text { text, sources, .. } = block {
                    if sources.is_empty() && text.contains("](") {
                        blocks.push(ui_blocks::text_with_sources(text));
                        continue;
                    }
                }
                blocks.push(block.clone());
            }
            continue;
        }
        let calls: Vec<ToolCallRef<'_>> = message
            .tool_calls
            .iter()
            .flatten()
            .map(|call| ToolCallRef {
                id: &call.id,
                name: &call.name,
                arguments: &call.arguments,
            })
            .collect();
        if let Some(mut derived) = ui_blocks::blocks_for_message(
            &message.role,
            &message.content,
            &calls,
            message.tool_call_id.as_deref(),
            message.name.as_deref(),
        ) {
            ui_blocks::finalize_blocks(&mut derived);
            blocks.extend(derived);
        }
    }
    blocks
}
