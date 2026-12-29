//! Private machine-generated capability discovery/selection data is not part
//! of the shareable transcript or the compaction summary. The owner still
//! sees original, encrypted tool calls/results in their own transcript.
use crate::db::{derive_blocks, Message};
use serde_json::json;
use std::collections::HashSet;

pub const FIND_TOOL: &str = "find_capabilities";
pub const SET_TOOL: &str = "set_capability_active";
const PRIVATE_RESULT: &str = "[Private capability operation]";

pub fn private_tool(name: &str) -> bool {
    matches!(name, FIND_TOOL | SET_TOOL)
}

pub fn redact_private_capability_messages(messages: &mut [Message]) {
    // All newly produced results have a name. Also resolve IDs for older or
    // malformed rows within this slice, including partial message windows.
    let ids: HashSet<_> = messages
        .iter()
        .filter_map(|message| message.tool_calls.as_ref())
        .flatten()
        .filter(|call| private_tool(&call.name))
        .map(|call| call.id.clone())
        .collect();
    for message in messages {
        let private_result = message.role == "tool"
            && (message.name.as_deref().is_some_and(private_tool)
                || message
                    .tool_call_id
                    .as_ref()
                    .is_some_and(|id| ids.contains(id)));
        let mut changed = private_result;
        if private_result {
            message.content = PRIVATE_RESULT.to_string();
            message.metadata = None;
        }
        if let Some(calls) = message.tool_calls.as_mut() {
            for call in calls {
                if private_tool(&call.name) {
                    call.arguments = json!({});
                    changed = true;
                }
            }
        }
        if changed {
            // Typed tool-call/result blocks duplicate raw arguments/content.
            // Rebuild them from the projection; never keep original blocks.
            message.blocks = derive_blocks(
                &message.role,
                &message.content,
                message.tool_calls.as_deref(),
                message.tool_call_id.as_deref(),
                message.name.as_deref(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{NewMessage, Store, ToolCall};

    #[test]
    fn owner_keeps_machine_data_but_share_read_and_compaction_projection_do_not() {
        let path = std::env::temp_dir().join(crate::db::random_id("hans-private-caps-"));
        std::fs::create_dir(&path).unwrap();
        let store = Store::open(&path.join("state.db")).unwrap();
        let session = store.create_session("alice", "privacy").unwrap();
        let calls = [
            ToolCall {
                id: "cap-find".into(),
                name: FIND_TOOL.into(),
                arguments: json!({"query":"private service name"}),
            },
            ToolCall {
                id: "cap-set".into(),
                name: SET_TOOL.into(),
                arguments: json!({"id":"private service id","active":true}),
            },
            ToolCall {
                id: "normal".into(),
                name: "read".into(),
                arguments: json!({"path":"shareable.txt"}),
            },
        ];
        for row in [
            NewMessage {
                role: "user",
                content: "Intentionally shared user text",
                ..Default::default()
            },
            NewMessage {
                role: "assistant",
                content: "Intentionally shared assistant text",
                tool_calls: Some(&calls),
                ..Default::default()
            },
            NewMessage {
                role: "tool",
                content: "private catalog description",
                tool_call_id: Some("cap-find"),
                name: Some(FIND_TOOL),
                metadata: Some(&json!({"source":"private metadata"})),
                ..Default::default()
            },
            NewMessage {
                role: "tool",
                content: "private activation revision",
                tool_call_id: Some("cap-set"),
                ..Default::default()
            },
            NewMessage {
                role: "tool",
                content: "Normal public tool result",
                tool_call_id: Some("normal"),
                name: Some("read"),
                ..Default::default()
            },
        ] {
            store.add_message(&session.id, "alice", row).unwrap();
        }
        let owner = store
            .list_readable_messages(&session.id, "alice", true, true, 100)
            .unwrap();
        let original = serde_json::to_string(&owner).unwrap();
        for secret in [
            "private service name",
            "private service id",
            "private catalog description",
            "private activation revision",
            "private metadata",
        ] {
            assert!(original.contains(secret), "{secret}");
        }
        assert!(store.grant_share(&session.id, "alice", "bob").unwrap());
        assert!(store.set_shared_public(&session.id, "alice", true).unwrap());
        let readers = ["bob", "carol"].map(|viewer| {
            store
                .list_readable_messages(&session.id, viewer, true, true, 100)
                .unwrap()
        });
        let mut compaction = owner;
        redact_private_capability_messages(&mut compaction);
        for projection in readers.into_iter().chain([compaction]) {
            let text = serde_json::to_string(&projection).unwrap();
            assert!(!text.contains("private service"));
            assert!(!text.contains("private catalog"));
            assert!(!text.contains("private activation"));
            assert!(!text.contains("private metadata"));
            for public in [
                "Intentionally shared user text",
                "Intentionally shared assistant text",
                "shareable.txt",
                "Normal public tool result",
            ] {
                assert!(text.contains(public), "{public}");
            }
            // Projection is idempotent and keeps valid tool-call relations.
            let mut repeated = projection.clone();
            redact_private_capability_messages(&mut repeated);
            assert_eq!(text, serde_json::to_string(&repeated).unwrap());
        }
        assert_eq!(
            original,
            serde_json::to_string(&store.list_messages(&session.id, "alice", 100).unwrap())
                .unwrap()
        );
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
