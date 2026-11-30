//! Update channel: check the Hans release feed, download a release tarball,
//! verify its SHA-256 (and an optional Ed25519 signature) and atomically
//! replace the running binary.
//!
//! The feed defaults to the public `all-the-rest/hans` GitHub releases; it can
//! point at a mirror through `update.apiBase`. TLS protects the download and
//! the checksum file; setting `update.publicKey` additionally requires a
//! detached Ed25519 signature next to the tarball.

use crate::config::UpdateConfig;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const USER_AGENT: &str = concat!("hans/", env!("CARGO_PKG_VERSION"));
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl Version {
    pub fn parse(text: &str) -> Result<Self, String> {
        let trimmed = text.trim().trim_start_matches('v');
        let (core, prerelease) = match trimmed.split_once('-') {
            Some((core, rest)) => (
                core,
                Some(rest.split('+').next().unwrap_or(rest).to_string()),
            ),
            None => (trimmed.split('+').next().unwrap_or(trimmed), None),
        };
        let mut parts = core.split('.');
        let major = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid version: {text}"))?;
        let minor = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid version: {text}"))?;
        let patch = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid version: {text}"))?;
        if parts.next().is_some() {
            return Err(format!("invalid version: {text}"));
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn is_newer_than(&self, other: &Self) -> bool {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                prerelease_cmp(&self.prerelease, &other.prerelease) == std::cmp::Ordering::Greater
            }
        }
    }
}

fn prerelease_cmp(left: &Option<String>, right: &Option<String>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => {
            let mut left = left.split('.');
            let mut right = right.split('.');
            loop {
                match (left.next(), right.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(left), Some(right)) => {
                        let ordering = match (left.parse::<u64>(), right.parse::<u64>()) {
                            (Ok(left), Ok(right)) => left.cmp(&right),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => left.cmp(right),
                        };
                        if ordering != Ordering::Equal {
                            return ordering;
                        }
                    }
                }
            }
        }
    }
}

pub fn platform() -> &'static str {
    std::env::consts::ARCH
}

#[derive(Clone, Debug)]
pub struct Asset {
    pub name: String,
    pub url: String,
}

pub struct Check {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    pub html_url: Option<String>,
    pub asset: Option<Asset>,
}

fn agent() -> ureq::Agent {
    ureq::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(USER_AGENT)
        .build()
}

fn get_text(url: &str) -> Result<String, String> {
    let response = agent()
        .get(url)
        .set("accept", "application/vnd.github+json")
        .call()
        .map_err(|error| format!("cannot reach {url}: {error}"))?;
    response
        .into_string()
        .map_err(|error| format!("cannot read {url}: {error}"))
}

fn get_bytes(url: &str) -> Result<Vec<u8>, String> {
    let response = agent()
        .get(url)
        .set("accept", "application/octet-stream")
        .call()
        .map_err(|error| format!("cannot reach {url}: {error}"))?;
    let mut reader = response.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {url}: {error}"))?;
    if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(format!("{url} exceeds the download limit"));
    }
    Ok(bytes)
}

pub fn parse_release(body: &Value, current: &str) -> Result<Check, String> {
    let tag = body
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "release feed has no tag_name".to_string())?;
    let latest = Version::parse(tag)?;
    let current_version = Version::parse(current)?;
    let expected = format!(
        "hans-{}-linux-{}.tar.gz",
        tag.trim_start_matches('v'),
        platform()
    );
    let asset = body
        .get("assets")
        .and_then(Value::as_array)
        .and_then(|assets| {
            assets.iter().find_map(|asset| {
                let name = asset.get("name").and_then(Value::as_str)?;
                if name != expected {
                    return None;
                }
                let url = asset.get("browser_download_url").and_then(Value::as_str)?;
                Some(Asset {
                    name: name.to_string(),
                    url: url.to_string(),
                })
            })
        });
    Ok(Check {
        current: current.to_string(),
        latest: tag.trim_start_matches('v').to_string(),
        update_available: latest.is_newer_than(&current_version),
        html_url: body
            .get("html_url")
            .and_then(Value::as_str)
            .map(str::to_string),
        asset,
    })
}

pub fn check(config: &UpdateConfig, current: &str) -> Result<Check, String> {
    if !config.enabled {
        return Err("update checks are disabled (update.enabled=false)".to_string());
    }
    let url = format!(
        "{}/repos/{}/releases/latest",
        config.api_base.trim_end_matches('/'),
        config.repository
    );
    let body: Value = serde_json::from_str(&get_text(&url)?)
        .map_err(|error| format!("invalid release feed from {url}: {error}"))?;
    parse_release(&body, current)
}

pub fn verify_sha256(bytes: &[u8], checksum_text: &str, asset_name: &str) -> Result<(), String> {
    let line = checksum_text.lines().next().unwrap_or("").trim();
    let mut pieces = line.split_whitespace();
    let expected = pieces
        .next()
        .ok_or_else(|| "empty checksum file".to_string())?;
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("malformed SHA-256 checksum".to_string());
    }
    if let Some(name) = pieces.next() {
        if name.trim_start_matches('*') != asset_name {
            return Err(format!("checksum is for {name}, expected {asset_name}"));
        }
    }
    let actual = format!("{:x}", Sha256::digest(bytes));
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err("SHA-256 checksum mismatch".to_string())
    }
}

/// Produce the detached base64 signature a release publishes as `<asset>.sig`.
pub fn sign(bytes: &[u8], secret_key: &str) -> Result<String, String> {
    let key_bytes = decode_len::<32>(secret_key, "signing key")?;
    let signing = SigningKey::from_bytes(&key_bytes);
    Ok(URL_SAFE_NO_PAD.encode(signing.sign(bytes).to_bytes()))
}

pub fn sign_file(secret_key: &str, path: &Path) -> Result<PathBuf, String> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let signature = sign(&bytes, secret_key)?;
    let signature_path = PathBuf::from(format!("{}.sig", path.display()));
    std::fs::write(&signature_path, format!("{signature}\n"))
        .map_err(|error| format!("cannot write {}: {error}", signature_path.display()))?;
    Ok(signature_path)
}

pub fn validate_public_key(text: &str) -> Result<(), String> {
    decode_len::<32>(text, "update.publicKey").map(|_| ())
}

pub fn verify_signature(
    public_key: &str,
    bytes: &[u8],
    signature_text: &str,
) -> Result<(), String> {
    let key_bytes = decode_len::<32>(public_key, "update.publicKey")?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "update.publicKey is not a valid Ed25519 key".to_string())?;
    let signature_bytes = decode_len::<64>(signature_text, "release signature")?;
    let signature = Signature::from_bytes(&signature_bytes);
    key.verify(bytes, &signature)
        .map_err(|_| "release signature does not match the tarball".to_string())
}

fn decode_len<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    let trimmed = text.trim();
    let candidates = [STANDARD.decode(trimmed), URL_SAFE_NO_PAD.decode(trimmed)];
    for bytes in candidates.into_iter().flatten() {
        if bytes.len() == N {
            let mut out = [0u8; N];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    Err(format!("{what} must be base64 for {N} bytes"))
}

fn write_verified(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut file = std::fs::File::create(path)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    Ok(())
}

/// Download and verify the release tarball into `workdir`.
pub fn download(config: &UpdateConfig, check: &Check, workdir: &Path) -> Result<PathBuf, String> {
    let asset = check
        .asset
        .as_ref()
        .ok_or_else(|| format!("release {} has no binary for this platform", check.latest))?;
    let bytes = get_bytes(&asset.url)?;
    let checksum = get_text(&format!("{}.sha256", asset.url))?;
    verify_sha256(&bytes, &checksum, &asset.name)?;
    if let Some(public_key) = config.public_key.as_deref() {
        let signature = get_text(&format!("{}.sig", asset.url))?;
        verify_signature(public_key, &bytes, &signature)?;
    }
    let path = workdir.join(&asset.name);
    write_verified(&path, &bytes)?;
    Ok(path)
}

/// Replace `target` with the `hans` binary from a release tarball. The new
/// binary is written next to the target first and then renamed over it, so a
/// crash never leaves a half-written executable.
pub fn apply(tarball: &Path, target: &Path) -> Result<(), String> {
    let file = std::fs::File::open(tarball)
        .map_err(|error| format!("cannot open {}: {error}", tarball.display()))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|error| format!("cannot read {}: {error}", tarball.display()))?;
    for entry in entries {
        let mut entry = entry.map_err(|error| format!("cannot read tarball: {error}"))?;
        let path = entry
            .path()
            .map_err(|error| format!("cannot read tar entry: {error}"))?
            .into_owned();
        if path.file_name().and_then(|name| name.to_str()) != Some("hans") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let parent = target
            .parent()
            .ok_or_else(|| "update target has no parent directory".to_string())?;
        let staging = parent.join(format!(
            ".{}.new-{}",
            target
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("hans"),
            std::process::id()
        ));
        let mut out = std::fs::File::create(&staging)
            .map_err(|error| format!("cannot write {}: {error}", staging.display()))?;
        std::io::copy(&mut entry, &mut out)
            .map_err(|error| format!("cannot write {}: {error}", staging.display()))?;
        out.flush().ok();
        drop(out);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
                .map_err(|error| format!("cannot chmod {}: {error}", staging.display()))?;
        }
        std::fs::rename(&staging, target).map_err(|error| {
            let _ = std::fs::remove_file(&staging);
            format!("cannot replace {}: {error}", target.display())
        })?;
        return Ok(());
    }
    Err(format!(
        "{} does not contain a hans binary",
        tarball.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "hans-update-{name}-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ))
    }

    fn tarball(version: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let content = b"#!/bin/sh\necho release\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(
                &mut header,
                format!("hans-{version}-linux-{}/hans", platform()),
                &content[..],
            )
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn versions_compare_including_prereleases() {
        assert!(Version::parse("v0.3.0")
            .unwrap()
            .is_newer_than(&Version::parse("0.2.9").unwrap()));
        assert!(!Version::parse("0.3.0")
            .unwrap()
            .is_newer_than(&Version::parse("0.3.0").unwrap()));
        assert!(Version::parse("0.3.0")
            .unwrap()
            .is_newer_than(&Version::parse("0.3.0-rc1").unwrap()));
        assert!(Version::parse("0.3.0-rc2")
            .unwrap()
            .is_newer_than(&Version::parse("0.3.0-rc1").unwrap()));
        assert!(Version::parse("nope").is_err());
        assert!(Version::parse("1.2").is_err());
    }

    #[test]
    fn release_feed_selects_the_platform_asset() {
        let body = serde_json::json!({
            "tag_name": "v0.3.0",
            "html_url": "https://example.invalid/release",
            "assets": [{
                "name": format!("hans-0.3.0-linux-{}.tar.gz", platform()),
                "browser_download_url": "https://example.invalid/hans.tar.gz"
            }]
        });
        let check = parse_release(&body, "0.2.0").unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest, "0.3.0");
        assert!(check.asset.is_some());

        let check = parse_release(&body, "0.3.0").unwrap();
        assert!(!check.update_available);
    }

    #[test]
    fn checksums_and_signatures_are_enforced() {
        let bytes = b"payload";
        let digest = format!("{:x}", Sha256::digest(bytes));
        assert!(verify_sha256(bytes, &format!("{digest}  hans.tar.gz"), "hans.tar.gz").is_ok());
        assert!(verify_sha256(bytes, &digest, "hans.tar.gz").is_ok());
        assert!(verify_sha256(b"other", &digest, "hans.tar.gz").is_err());
        assert!(verify_sha256(bytes, &format!("{digest}  other.tar.gz"), "hans.tar.gz").is_err());
        assert!(verify_sha256(bytes, "not-a-digest", "hans.tar.gz").is_err());

        let signing = SigningKey::from_bytes(&[5u8; 32]);
        let signature = signing.sign(bytes);
        let public = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
        let sig = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        assert!(verify_signature(&public, bytes, &sig).is_ok());
        assert!(verify_signature(&public, b"tampered", &sig).is_err());
        let other = URL_SAFE_NO_PAD.encode(
            SigningKey::from_bytes(&[6u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(verify_signature(&other, bytes, &sig).is_err());
        assert!(verify_signature("bad", bytes, &sig).is_err());
    }

    #[test]
    fn signing_and_verifying_round_trip_through_files() {
        let dir = temp("sign");
        std::fs::create_dir_all(&dir).unwrap();
        let signing = SigningKey::from_bytes(&[77u8; 32]);
        let secret = URL_SAFE_NO_PAD.encode(signing.to_bytes());
        let public = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
        let tarball = dir.join("hans.tar.gz");
        std::fs::write(&tarball, b"release bytes").unwrap();
        let signature = sign_file(&secret, &tarball).unwrap();
        let text = std::fs::read_to_string(&signature).unwrap();
        verify_signature(&public, b"release bytes", &text).unwrap();
        assert!(verify_signature(&public, b"other bytes", &text).is_err());
        assert!(sign_file("bad", &tarball).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_extracts_and_replaces_the_binary() {
        let dir = temp("apply");
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("release.tar.gz");
        std::fs::write(&archive, tarball("9.9.9")).unwrap();
        let target = dir.join("hans");
        std::fs::write(&target, "old").unwrap();
        apply(&archive, &target).unwrap();
        assert!(std::fs::read_to_string(&target)
            .unwrap()
            .contains("echo release"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o111,
                0
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    fn serve_release(
        listener: std::net::TcpListener,
        release: serde_json::Value,
        tarball: Vec<u8>,
        signature: Option<String>,
    ) -> std::thread::JoinHandle<()> {
        use std::io::{Read, Write};
        std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let read = stream.read(&mut chunk).unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&request);
                let path = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let digest = format!("{:x}", Sha256::digest(&tarball));
                let body: Vec<u8> = match path.as_str() {
                    "/repos/all-the-rest/hans/releases/latest" => release.to_string().into_bytes(),
                    "/download" => tarball.clone(),
                    "/download.sha256" => {
                        format!("{digest}  hans-9.9.9-linux-{}.tar.gz", platform()).into_bytes()
                    }
                    "/download.sig" => signature.clone().unwrap_or_default().into_bytes(),
                    _ => b"not found".to_vec(),
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        })
    }

    #[test]
    fn check_download_verify_and_apply_against_a_local_feed() {
        let dir = temp("feed");
        std::fs::create_dir_all(&dir).unwrap();
        let signing = SigningKey::from_bytes(&[55u8; 32]);
        let public = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
        let tarball = tarball("9.9.9");
        let signature = URL_SAFE_NO_PAD.encode(signing.sign(&tarball).to_bytes());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = serve_release(
            listener,
            serde_json::json!({
                "tag_name": "v9.9.9",
                "html_url": "https://example.invalid/release",
                "assets": [{
                    "name": format!("hans-9.9.9-linux-{}.tar.gz", platform()),
                    "browser_download_url": format!("http://127.0.0.1:{port}/download")
                }]
            }),
            tarball,
            Some(signature),
        );
        let config = UpdateConfig {
            enabled: true,
            repository: "all-the-rest/hans".to_string(),
            api_base: format!("http://127.0.0.1:{port}"),
            public_key: Some(public),
        };
        let check = check(&config, "0.2.0").unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest, "9.9.9");
        let tar = download(&config, &check, &dir).unwrap();
        let target = dir.join("hans");
        std::fs::write(&target, "old").unwrap();
        apply(&tar, &target).unwrap();
        assert!(std::fs::read_to_string(&target)
            .unwrap()
            .contains("echo release"));
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
