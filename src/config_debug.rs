//! Redacting `Debug` impls for `Config` and `User`.
//!
//! `Config` is cloned into long-lived runtime handles and may end up in a log
//! line or panic message, so its derived `Debug` must never print the HMAC
//! secret, encryption key, provider credentials or password hashes. `User` is
//! printed through the directory and the config, so it redacts its own hash.

use super::{Config, EncryptionConfig, User};
use std::fmt;

impl fmt::Debug for User {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("User")
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("external_id", &self.external_id.as_deref().map(|_| "<set>"))
            .field("disabled", &self.disabled)
            .finish()
    }
}

struct RedactedEncryption<'a>(&'a EncryptionConfig);

impl fmt::Debug for RedactedEncryption<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptionConfig")
            .field(
                "key",
                &if self.0.key.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
            .field("required", &self.0.required)
            .finish()
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately a sanitized subset: provider/MCP blocks can carry
        // credentials and the raw JSON is the unredacted file. Fields are
        // additive, so `finish_non_exhaustive` keeps new ones opt-in.
        formatter
            .debug_struct("Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("db", &self.db)
            .field("source", &self.source)
            .field("config_path", &self.config_path)
            .field("secret", &"<redacted>")
            .field("encryption", &RedactedEncryption(&self.encryption))
            .field("users", &self.user_list())
            .field("permissions", &self.permissions)
            .field("sandbox", &self.sandbox)
            .field("agent", &self.agent)
            .field("limits", &self.limits)
            .field("sso", &self.sso)
            .field("web", &self.web)
            .field("sharing", &self.sharing)
            .field("automations", &self.automations)
            .field("functions", &self.functions)
            .field("plugins", &self.plugins)
            .field("storage", &self.storage)
            .field("retention", &self.retention)
            .field("tool_gates", &self.tool_gates)
            .field("attachments", &self.attachments)
            .field("browser", &self.browser)
            .field("queue_max_depth", &self.queue_max_depth)
            .field("model_entries", &self.model_entries.len())
            .finish_non_exhaustive()
    }
}
