//! Encryption at rest for session content.
//!
//! Every user gets their own data-encryption key, derived with HKDF-SHA256
//! from the master key and the username. Ciphertexts are bound to the user
//! with AEAD associated data, so a row copied to another user (or a restored
//! database used with a different key) fails to decrypt instead of leaking.
//!
//! Stored format: `hans1:<base64 nonce>:<base64 ciphertext+tag>`.
//! Rows written before encryption was enabled stay plaintext and are read as
//! such; `hans keys rotate` re-encrypts them.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

pub const PREFIX: &str = "hans1:";
const MASTER_SALT: &[u8] = b"hans-encryption-master-v1";
const USER_SALT: &[u8] = b"hans-user-key-v1";
const NONCE_LEN: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An explicit base64 key from `encryption.key`.
    Key,
    /// No explicit key: derived deterministically from `config.secret`.
    Secret,
    /// Encryption disabled (tests and read-only compatibility helpers).
    Disabled,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Key => "key",
            Source::Secret => "secret-derived",
            Source::Disabled => "disabled",
        }
    }
}

#[derive(Clone)]
pub struct Crypto {
    enabled: bool,
    source: Source,
    master: [u8; 32],
}

pub fn decode_key(text: &str) -> Result<[u8; 32], String> {
    let trimmed = text.trim();
    let candidates = [
        STANDARD.decode(trimmed),
        STANDARD_NO_PAD.decode(trimmed),
        URL_SAFE.decode(trimmed),
        URL_SAFE_NO_PAD.decode(trimmed),
    ];
    for bytes in candidates.into_iter().flatten() {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    Err("encryption key must be 32 bytes encoded as base64".to_string())
}

pub fn encode_key(key: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

impl Crypto {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            source: Source::Disabled,
            master: [0u8; 32],
        }
    }

    pub fn new(master: [u8; 32]) -> Self {
        Self {
            enabled: true,
            source: Source::Key,
            master,
        }
    }

    /// Build the crypto layer from configuration. Without an explicit key the
    /// master key is derived from `config.secret`, so existing installations
    /// get encryption at rest without a migration step.
    pub fn from_config(key: Option<&str>, secret: &str, required: bool) -> Result<Self, String> {
        match key.map(str::trim).filter(|value| !value.is_empty()) {
            Some(text) => Ok(Self::new(decode_key(text)?)),
            None if required => Err(
                "encryption.required is set but encryption.key is missing (use `hans keys generate`)"
                    .to_string(),
            ),
            None => {
                let hkdf = Hkdf::<Sha256>::new(Some(MASTER_SALT), secret.as_bytes());
                let mut master = [0u8; 32];
                hkdf.expand(b"hans-master-from-secret", &mut master)
                    .map_err(|_| "cannot derive encryption key from config.secret".to_string())?;
                Ok(Self {
                    enabled: true,
                    source: Source::Secret,
                    master,
                })
            }
        }
    }

    pub fn source(&self) -> Source {
        self.source
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    fn user_key(&self, username: &str) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(Some(USER_SALT), &self.master);
        let mut key = [0u8; 32];
        hkdf.expand(username.as_bytes(), &mut key)
            .expect("32 bytes is a valid HKDF output length");
        key
    }

    fn aad(username: &str) -> Vec<u8> {
        format!("hans1:{username}").into_bytes()
    }

    fn aad_ns(username: &str, namespace: &str) -> Vec<u8> {
        format!("hans1:{username}:{namespace}").into_bytes()
    }

    pub fn encrypt(&self, username: &str, plaintext: &str) -> Result<String, String> {
        self.encrypt_aad(username, plaintext, &Self::aad(username))
    }

    pub fn decrypt(&self, username: &str, stored: &str) -> Result<String, String> {
        self.decrypt_aad(username, stored, &Self::aad(username))
    }

    /// Namespaced variant for KV values: AAD `hans1:<username>:<namespace>`
    /// binds a sealed value to its owner *and* namespace, so a row copied to
    /// another user or renamed to another namespace fails AEAD verification.
    pub fn encrypt_ns(
        &self,
        username: &str,
        namespace: &str,
        plaintext: &str,
    ) -> Result<String, String> {
        self.encrypt_aad(username, plaintext, &Self::aad_ns(username, namespace))
    }

    pub fn decrypt_ns(
        &self,
        username: &str,
        namespace: &str,
        stored: &str,
    ) -> Result<String, String> {
        self.decrypt_aad(username, stored, &Self::aad_ns(username, namespace))
    }

    fn encrypt_aad(&self, username: &str, plaintext: &str, aad: &[u8]) -> Result<String, String> {
        if !self.enabled {
            return Ok(plaintext.to_string());
        }
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.user_key(username)));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).expect("operating system random source");
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad,
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        Ok(format!(
            "{PREFIX}{}:{}",
            URL_SAFE_NO_PAD.encode(nonce_bytes),
            URL_SAFE_NO_PAD.encode(ciphertext)
        ))
    }

    fn decrypt_aad(&self, username: &str, stored: &str, aad: &[u8]) -> Result<String, String> {
        if !stored.starts_with(PREFIX) {
            return Ok(stored.to_string());
        }
        if !self.enabled {
            return Err(
                "the database contains encrypted content but no encryption key is configured"
                    .to_string(),
            );
        }
        let rest = &stored[PREFIX.len()..];
        let (nonce_text, ciphertext_text) = rest
            .split_once(':')
            .ok_or_else(|| "malformed encrypted value".to_string())?;
        let nonce_bytes = URL_SAFE_NO_PAD
            .decode(nonce_text)
            .map_err(|_| "malformed encrypted value".to_string())?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err("malformed encrypted value".to_string());
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(ciphertext_text)
            .map_err(|_| "malformed encrypted value".to_string())?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.user_key(username)));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                "cannot decrypt content: wrong encryption key or tampered/copied row".to_string()
            })?;
        String::from_utf8(plaintext).map_err(|_| "decrypted content is not UTF-8".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto() -> Crypto {
        Crypto::new([7u8; 32])
    }

    #[test]
    fn round_trip_and_user_binding() {
        let crypto = crypto();
        let sealed = crypto.encrypt("alice", "secret plans").unwrap();
        assert!(sealed.starts_with(PREFIX));
        assert!(!sealed.contains("secret plans"));
        assert_eq!(crypto.decrypt("alice", &sealed).unwrap(), "secret plans");
        assert!(crypto.decrypt("bob", &sealed).is_err());
    }

    #[test]
    fn tampering_and_wrong_keys_are_rejected() {
        let crypto = crypto();
        let mut sealed = crypto.encrypt("alice", "hello").unwrap();
        sealed.push('A');
        assert!(crypto.decrypt("alice", &sealed).is_err());

        let other = Crypto::new([8u8; 32]);
        let sealed = crypto.encrypt("alice", "hello").unwrap();
        assert!(other.decrypt("alice", &sealed).is_err());
    }

    #[test]
    fn plaintext_rows_stay_readable_and_empty_stays_empty() {
        let crypto = crypto();
        assert_eq!(
            crypto.decrypt("alice", "legacy plaintext").unwrap(),
            "legacy plaintext"
        );
        assert_eq!(crypto.encrypt("alice", "").unwrap(), "");
        assert_eq!(crypto.decrypt("alice", "").unwrap(), "");
    }

    #[test]
    fn disabled_crypto_refuses_ciphertext() {
        let sealed = crypto().encrypt("alice", "hello").unwrap();
        let disabled = Crypto::disabled();
        assert!(disabled.decrypt("alice", &sealed).is_err());
        assert_eq!(disabled.encrypt("alice", "x").unwrap(), "x");
    }

    #[test]
    fn secret_derivation_is_stable_and_key_formats_parse() {
        let a = Crypto::from_config(None, "0123456789abcdef", false).unwrap();
        let b = Crypto::from_config(None, "0123456789abcdef", false).unwrap();
        let sealed = a.encrypt("alice", "hello").unwrap();
        assert_eq!(b.decrypt("alice", &sealed).unwrap(), "hello");
        assert_eq!(a.source(), Source::Secret);

        let key = [9u8; 32];
        for text in [
            STANDARD.encode(key),
            STANDARD_NO_PAD.encode(key),
            URL_SAFE.encode(key),
            URL_SAFE_NO_PAD.encode(key),
        ] {
            assert_eq!(decode_key(&text).unwrap(), key);
        }
        assert!(decode_key("short").is_err());
        assert!(Crypto::from_config(None, "0123456789abcdef", true).is_err());
    }
}
