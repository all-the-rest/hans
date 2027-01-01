//! UI-bearing tool helpers kept out of `agent.rs` (ratchet). This is a child
//! module of `agent`, so it reaches the agent's private fields exactly like
//! the code it replaced.

use super::Agent;
use crate::db::NewMessage;
use serde_json::{json, Value};

impl Agent {
    /// Persist typed blocks as a `ui` message and stream it immediately. Every
    /// caller goes through schema validation and the owner-scoped store.
    pub(super) fn emit_ui(
        &self,
        session_id: &str,
        username: &str,
        blocks: Vec<ui_blocks::Block>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<(), String> {
        ui_blocks::validate_blocks(&blocks)?;
        let text = serde_json::to_string(&blocks).map_err(|error| error.to_string())?;
        let message = self.store.add_message(
            session_id,
            username,
            NewMessage {
                role: "ui",
                content: &text,
                ..Default::default()
            },
        )?;
        if !emit(&json!({"type": "ui", "message": message})) {
            return Err("client disconnected".to_string());
        }
        Ok(())
    }

    /// Metadata-only app tool: no fetch and no runtime hashing. The admin
    /// pinned URL/version/hash when the server was configured.
    pub(super) fn app_bundle_tool(
        &self,
        session_id: &str,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<String, String> {
        let field = |key: &str| {
            args.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("app_bundle.{key} must be a string"))
        };
        let src = field("src")?;
        let version = field("version")?;
        let sha256 = field("sha256")?;
        ui_blocks::apps::validate_applet_metadata(Some(version), Some(sha256), src)?;
        let Some(bundle) =
            ui_blocks::apps::find_bundle(&self.config.app_bundles, src, version, sha256)
        else {
            return Err(format!(
                "app bundle is not allowlisted: no web.appBundles entry matches src={src}, version={version}, sha256={sha256}"
            ));
        };
        let requested = args
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let title = if requested.is_empty() {
            "App".to_string()
        } else {
            requested.to_string()
        };
        let height = args
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value > 0);
        let block = ui_blocks::Block::Applet {
            id: format!("app:{}", sha256.chars().take(12).collect::<String>()),
            title: title.clone(),
            src: bundle.src.clone(),
            height,
            fallback: None,
            version: Some(version.to_string()),
            sha256: Some(sha256.to_string()),
        };
        self.emit_ui(session_id, username, vec![block], emit)?;
        Ok(format!(
            "Pinned app \"{title}\" v{version} stored as a typed UI block for supported clients."
        ))
    }

    /// Each revision is one `ui` message. Counting prior messages (not widget
    /// state) keeps revisions stable across restarts and owner-scoped.
    pub(super) fn document_tool(
        &self,
        session_id: &str,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<String, String> {
        self.document_tool_with_publication(session_id, username, args, emit, false)
            .map(|(text, _)| text)
    }

    pub(super) fn document_tool_with_publication(
        &self,
        session_id: &str,
        username: &str,
        args: &Value,
        emit: &mut dyn FnMut(&Value) -> bool,
        direct: bool,
    ) -> Result<(String, Option<crate::asset_store::GeneratedFile>), String> {
        let publish = match args.get("publish") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) if direct => true,
            Some(Value::Bool(true)) => {
                return Err("publication requires a direct document tool call".into())
            }
            _ => return Err("document.publish must be a boolean".into()),
        };
        let field = |key: &str| {
            args.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("document.{key} must be a string"))
        };
        let id = field("id")?.trim();
        let title = field("title")?.trim();
        let content = field("content")?;
        let prior = self.store.list_messages(session_id, username, u32::MAX)?;
        let revisions = prior
            .iter()
            .filter(|message| {
                message.role == "ui"
                    && message.blocks.as_ref().is_some_and(|blocks| {
                        blocks.iter().any(|block| {
                            matches!(block, ui_blocks::Block::Document { id: stored, .. } if stored == id)
                        })
                    })
            })
            .count();
        let revision = u32::try_from(revisions + 1).unwrap_or(u32::MAX);
        ui_blocks::apps::validate_document(id, title, revision, content)?;
        let block = ui_blocks::Block::Document {
            id: id.to_string(),
            title: title.to_string(),
            revision,
            content: content.to_string(),
        };
        self.emit_ui(session_id, username, vec![block], emit)?;
        let publication =
            publish.then(|| crate::asset_store::GeneratedFile::for_document(revision, content));
        Ok((
            format!("Document \"{id}\" stored as revision {revision}."),
            publication,
        ))
    }
}
