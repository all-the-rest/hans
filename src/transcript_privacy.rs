//! Non-owner transcript metadata redaction. Shared transcript readers
//! (named grants and public sharing) may read status and text, but must never
//! receive persisted asset metadata (id, label, digest, byte length, mode) or
//! automation run pins; retained original bytes and catalog routes remain
//! owner-only.

use serde_json::Value;

pub(crate) fn redact_non_owner_metadata(metadata: &mut Value) {
    crate::run_pins::strip_metadata(metadata);
    if let Some(object) = metadata.as_object_mut() {
        object.remove("assets");
        object.remove("generatedOutput");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_asset_metadata_but_keeps_shareable_status_fields() {
        let mut metadata = json!({
            "automation": {"id": "run-1"},
            "runPins": {"mcpServers": [], "systemPrompt": "default"},
            "assets": [{"id": "a1", "label": "secret.txt", "digest": "deadbeef", "byteLen": 12, "mode": "vision"}],
            "generatedOutput": {"id": "test-out", "displayName": "test-output.txt"},
            "status": "completed"
        });
        redact_non_owner_metadata(&mut metadata);
        assert_eq!(
            metadata,
            json!({"automation": {"id": "run-1"}, "status": "completed"})
        );
        assert!(!metadata.to_string().contains("secret.txt"));
        assert!(!metadata.to_string().contains("deadbeef"));
    }

    #[test]
    fn non_object_metadata_and_absent_assets_are_noops() {
        let mut metadata = json!(null);
        redact_non_owner_metadata(&mut metadata);
        assert_eq!(metadata, Value::Null);
        let mut metadata = json!({"status": "ok"});
        redact_non_owner_metadata(&mut metadata);
        assert_eq!(metadata, json!({"status": "ok"}));
    }
}
