//! Shared validation helpers for app widgets (issue #22).
//!
//! Bundles are pinned by the admin, never chosen freely by a model: an applet
//! may carry `version`/`sha256` only with an admin allowlist entry and an
//! https URL. Documents are stored as messages; their revision is counted from
//! earlier messages, not from server-side widget state.

use serde::{Deserialize, Serialize};

pub const MAX_VERSION_LEN: usize = 64;
pub const SHA256_HEX_LEN: usize = 64;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_TITLE_LEN: usize = 200;
pub const MAX_DOCUMENT_CONTENT_LEN: usize = 200_000;
pub const MIN_REVISION: u32 = 1;

/// One admin-vetted bundle. Configured under `web.appBundles` with the exact
/// URL, version and lowercase SHA-256 the admin verified out of band.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppBundle {
    pub src: String,
    pub version: String,
    pub sha256: String,
}

impl AppBundle {
    /// Fail closed: never accept a plain-http bundle, even when configured.
    pub fn validate(&self) -> Result<(), String> {
        if !https_src(&self.src) {
            return Err("bundle src must be an https URL".into());
        }
        if !valid_version(&self.version) {
            return Err(format!(
                "bundle version must be 1..={MAX_VERSION_LEN} non-control characters"
            ));
        }
        if !valid_sha256(&self.sha256) {
            return Err("bundle sha256 must be 64 lowercase hex characters".into());
        }
        Ok(())
    }
}

pub fn https_src(src: &str) -> bool {
    src.to_ascii_lowercase().starts_with("https://")
        && !src.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn valid_version(version: &str) -> bool {
    let len = version.chars().count();
    (1..=MAX_VERSION_LEN).contains(&len) && !version.chars().any(char::is_control)
}

pub fn valid_sha256(sha256: &str) -> bool {
    sha256.len() == SHA256_HEX_LEN
        && sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Exact-match allowlist lookup: URL, version and hash must all agree.
pub fn find_bundle<'a>(
    entries: &'a [AppBundle],
    src: &str,
    version: &str,
    sha256: &str,
) -> Option<&'a AppBundle> {
    entries
        .iter()
        .find(|entry| entry.src == src && entry.version == version && entry.sha256 == sha256)
}

/// Validate the optional metadata on an `applet` block. Pinned metadata
/// upgrades the URL requirement to https-only.
pub fn validate_applet_metadata(
    version: Option<&str>,
    sha256: Option<&str>,
    src: &str,
) -> Result<(), String> {
    if let Some(version) = version {
        if !valid_version(version) {
            return Err(format!(
                "applet version must be 1..={MAX_VERSION_LEN} non-control characters"
            ));
        }
    }
    if let Some(sha256) = sha256 {
        if !valid_sha256(sha256) {
            return Err("applet sha256 must be 64 lowercase hex characters".into());
        }
    }
    if (version.is_some() || sha256.is_some()) && !https_src(src) {
        return Err("applet with version or sha256 requires an https src".into());
    }
    Ok(())
}

/// Guardrails for a `document` block. `revision` is supplied by the caller
/// (the server counts prior messages), but still validated on the wire.
pub fn validate_document(
    id: &str,
    title: &str,
    revision: u32,
    content: &str,
) -> Result<(), String> {
    let id_len = id.chars().count();
    if !(1..=MAX_ID_LEN).contains(&id_len) {
        return Err(format!("document id must be 1..={MAX_ID_LEN} characters"));
    }
    let title_len = title.chars().count();
    if !(1..=MAX_TITLE_LEN).contains(&title_len) {
        return Err(format!(
            "document title must be 1..={MAX_TITLE_LEN} characters"
        ));
    }
    if revision < MIN_REVISION {
        return Err("document revision must be >= 1".into());
    }
    if content.chars().count() > MAX_DOCUMENT_CONTENT_LEN {
        return Err(format!(
            "document content must be at most {MAX_DOCUMENT_CONTENT_LEN} characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_validation_is_strict() {
        assert!(valid_sha256(&"a".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
        assert!(!valid_sha256(&"g".repeat(64)));
        assert!(valid_version("v1.2.3"));
        assert!(!valid_version(""));
        assert!(!valid_version(&"x".repeat(MAX_VERSION_LEN + 1)));
        assert!(https_src("https://example.test/app"));
        assert!(!https_src("http://example.test/app"));
        assert!(validate_applet_metadata(Some("v1"), None, "https://x.test").is_ok());
        assert!(validate_applet_metadata(Some("v1"), None, "http://x.test").is_err());
    }
}
