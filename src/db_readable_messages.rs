//! Owner/share-aware transcript projection.
#[path = "db_transcript_page.rs"]
mod transcript_page;
use super::{Message, Store};
pub(crate) use transcript_page::{TranscriptPageError, TranscriptPageRequest};
impl Store {
    /// Read-only transcript for a shared viewer. The session is resolved with
    /// the readable predicate first; decryption always uses the owner key.
    pub fn list_readable_messages(
        &self,
        session_id: &str,
        viewer: &str,
        public_allowed: bool,
        grants_allowed: bool,
        limit: u32,
    ) -> Result<Vec<Message>, String> {
        match self.get_readable_session(session_id, viewer, public_allowed, grants_allowed)? {
            Some(session) => {
                let mut messages =
                    self.messages_for(session_id, &session.username, limit, false, 0)?;
                if session.username != viewer {
                    crate::runtime_capability_privacy::redact_private_capability_messages(
                        &mut messages,
                    );
                    for message in &mut messages {
                        if let Some(metadata) = message.metadata.as_mut() {
                            crate::transcript_privacy::redact_non_owner_metadata(metadata);
                        }
                    }
                }
                Ok(messages)
            }
            None => Ok(Vec::new()),
        }
    }
}
