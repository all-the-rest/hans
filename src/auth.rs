use crate::config::Config;
use crate::ratelimit::RateLimiter;
use crate::sso;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use scrypt::{scrypt, Params};
use sha2::Sha256;
use std::net::IpAddr;

pub const COOKIE_NAME: &str = "hans_session";
pub const COOKIE_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;
const SCRYPT_LOG_N: u8 = 14;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const KEY_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("operating system random source");
    bytes
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let salt = URL_SAFE_NO_PAD.encode(random_bytes::<16>());
    let params = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P).map_err(|e| e.to_string())?;
    let mut derived = [0u8; KEY_LEN];
    scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut derived)
        .map_err(|e| format!("scrypt failed: {e}"))?;
    Ok(format!(
        "scrypt${}${}${}",
        (1u32 << SCRYPT_LOG_N),
        salt,
        URL_SAFE_NO_PAD.encode(derived)
    ))
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "scrypt" {
        return false;
    }
    let cost = match parts[1].parse::<u32>() {
        Ok(value) if value >= 2 && value.is_power_of_two() => value,
        _ => return false,
    };
    let log_n = cost.trailing_zeros() as u8;
    let params = match Params::new(log_n, SCRYPT_R, SCRYPT_P) {
        Ok(params) => params,
        Err(_) => return false,
    };
    let mut derived = [0u8; KEY_LEN];
    if scrypt(
        password.as_bytes(),
        parts[2].as_bytes(),
        &params,
        &mut derived,
    )
    .is_err()
    {
        return false;
    }
    let expected = match URL_SAFE_NO_PAD.decode(parts[3]) {
        Ok(expected) => expected,
        Err(_) => return false,
    };
    constant_time_eq(&expected, &derived)
}

pub fn verify_user(config: &Config, username: &str, password: &str) -> Option<String> {
    let user = config.active_user(username)?;
    if verify_password(password, &user.password_hash) {
        Some(user.username)
    } else {
        None
    }
}

fn hmac(secret: &str, payload: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(b"hans-session-v1");
    mac.update(payload.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Per-user cookie binding: a short digest of the current password hash.
///
/// A cookie carries this value and is only accepted while it still matches
/// the account's current hash. Re-creating a deleted name (fresh scrypt salt
/// even for the same password) or changing the password therefore revokes
/// every cookie issued under the old identity, instead of reviving a
/// 30-day token that only names the account.
pub fn user_fingerprint(password_hash: &str) -> String {
    use sha2::Digest;
    let digest = Sha256::digest(password_hash.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..12])
}

pub fn sign_cookie(
    secret: &str,
    username: &str,
    fingerprint: &str,
    expires: i64,
    now_ms: i64,
) -> Result<String, String> {
    if expires * 1000 <= now_ms {
        return Err("expired".to_string());
    }
    let name = URL_SAFE_NO_PAD.encode(username.as_bytes());
    let payload = format!("{name}.{fingerprint}.{expires}");
    let mac = URL_SAFE_NO_PAD.encode(hmac(secret, &payload));
    Ok(format!("{payload}.{mac}"))
}

/// Verify the signature and expiry, returning `(username, fingerprint)`.
/// Callers must compare the fingerprint with [`user_fingerprint`] of the
/// currently stored hash before trusting the identity.
pub fn verify_cookie(secret: &str, token: &str, now_ms: i64) -> Option<(String, String)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let expires = parts[2].parse::<i64>().ok()?;
    if expires
        .checked_mul(1000)
        .map(|millis| millis <= now_ms)
        .unwrap_or(true)
    {
        return None;
    }
    let username = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[0]).ok()?).ok()?;
    let fingerprint = parts[1].to_string();
    let expected = sign_cookie(secret, &username, &fingerprint, expires, now_ms).ok()?;
    if constant_time_eq(expected.as_bytes(), token.as_bytes()) {
        Some((username, fingerprint))
    } else {
        None
    }
}

pub fn parse_basic(header: &str) -> Option<(String, String)> {
    let mut pieces = header.split_whitespace();
    let scheme = pieces.next()?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = pieces.next()?;
    if pieces.next().is_some() {
        return None;
    }
    if !encoded
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (username, password) = decoded.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let part = part.trim();
        if let Some((key, value)) = part.split_once('=') {
            if key == name {
                return Some(value);
            }
        }
    }
    None
}

pub struct Auth {
    pub username: String,
    pub issue_cookie: Option<String>,
    /// How the request authenticated: `password`, `cookie` or `sso`.
    pub via: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized,
    RateLimited { retry_after_ms: u64 },
}

const LOGIN_WINDOW_MS: u64 = 60_000;

fn basic_allowed(config: &Config) -> bool {
    config.sso.mode != "header" || config.sso.allow_basic
}

fn login_attempt(
    client: &str,
    config: &Config,
    limiter: &RateLimiter,
    now_ms: i64,
) -> Result<(), AuthError> {
    limiter
        .check(
            &format!("login:{client}"),
            config.limits.login_per_minute,
            LOGIN_WINDOW_MS,
            now_ms.max(0) as u64,
        )
        .map_err(|retry_after_ms| AuthError::RateLimited { retry_after_ms })
}

/// Optional hook used by the HTTP layer to provision an unknown SSO principal
/// when `sso.autoCreateUsers` is enabled. It must persist the user (or return
/// false) and must never be called without a trusted proxy match.
pub type AutoCreateFn<'a> = &'a dyn Fn(&str) -> bool;

/// Authenticate a request. SSO proxy headers are checked first (only from a
/// trusted peer), then Basic auth, then the signed cookie. Basic attempts
/// (successful and failed), requests without valid credentials and rejected
/// SSO identities consume the per-address login bucket; successful SSO
/// requests do not.
pub fn authenticate(
    headers: &[(String, String)],
    config: &Config,
    peer: Option<IpAddr>,
    limiter: &RateLimiter,
    now_ms: i64,
) -> Result<Auth, AuthError> {
    authenticate_with(headers, config, peer, limiter, now_ms, None)
}

/// [`authenticate`] with an optional explicit-provisioning hook. Implicit SSO
/// user creation is off unless both `sso.autoCreateUsers` and the hook are
/// present; an unknown principal is rejected otherwise.
pub fn authenticate_with(
    headers: &[(String, String)],
    config: &Config,
    peer: Option<IpAddr>,
    limiter: &RateLimiter,
    now_ms: i64,
    auto_create: Option<AutoCreateFn<'_>>,
) -> Result<Auth, AuthError> {
    let client = peer
        .map(|address| address.to_string())
        .unwrap_or_else(|| "unknown".to_string());

    if config.sso.mode == "header" && sso::trusted_proxy(&config.sso.trusted_proxies, peer) {
        match sso::header_user_from(headers, &config.sso.headers) {
            sso::Match::Single(name) => {
                let mut counted = false;
                if sso::valid_forwarded_username(name) {
                    let mut user = config.active_user(name);
                    if user.is_none() && config.sso.auto_create_users && config.user(name).is_none()
                    {
                        if let Some(create) = auto_create {
                            // Provisioning costs scrypt plus an fsync'd config
                            // write, so an unknown principal is charged to the
                            // per-address login bucket *before* the work.
                            login_attempt(&client, config, limiter, now_ms)?;
                            counted = true;
                            if create(name) {
                                user = config.active_user(name);
                            }
                        }
                    }
                    if let Some(user) = user {
                        // A successful SSO request carries no credential to guess:
                        // the proxy already authenticated the user. Counting these
                        // against the per-address login bucket would throttle normal
                        // traffic behind a shared proxy address.
                        return Ok(Auth {
                            username: user.username,
                            issue_cookie: None,
                            via: "sso",
                        });
                    }
                }
                // Rejected forwarded identities are counted, so a compromised or
                // misconfigured proxy cannot spray unknown usernames. A failed
                // auto-create was already charged above.
                if !counted {
                    login_attempt(&client, config, limiter, now_ms)?;
                }
                return Err(AuthError::Unauthorized);
            }
            sso::Match::Ambiguous => {
                // Two configured headers (or the same one appended twice) can
                // only result from a proxy that failed to replace client input.
                // Reject before Basic/cookie fallback, even with allowBasicAuth.
                login_attempt(&client, config, limiter, now_ms)?;
                return Err(AuthError::Unauthorized);
            }
            sso::Match::Absent => {}
        }
    }

    let authorization = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.as_str());
    if let Some((username, password)) = authorization.and_then(parse_basic) {
        // Basic credentials are re-sent with every request (unlike the cookie),
        // so successful and failed Basic attempts both count against the
        // per-address login bucket. The browser switches to the cookie after
        // the first response.
        login_attempt(&client, config, limiter, now_ms)?;
        if !basic_allowed(config) {
            return Err(AuthError::Unauthorized);
        }
        // One read of the live record: a concurrent password rotation must
        // not let the cookie be bound to a hash that was not the verified one.
        let Some(record) = config.active_user(&username) else {
            return Err(AuthError::Unauthorized);
        };
        if !verify_password(&password, &record.password_hash) {
            return Err(AuthError::Unauthorized);
        }
        let expires = now_ms / 1000 + COOKIE_TTL_SECONDS;
        let fingerprint = user_fingerprint(&record.password_hash);
        return Ok(Auth {
            username: record.username,
            issue_cookie: sign_cookie(&config.secret, &username, &fingerprint, expires, now_ms)
                .ok(),
            via: "password",
        });
    }

    if let Some(cookie_header) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value.as_str())
    {
        if let Some(token) = cookie_value(cookie_header, COOKIE_NAME) {
            if let Some((username, fingerprint)) = verify_cookie(&config.secret, token, now_ms) {
                // Disabled accounts fail here on every request, so a cookie
                // issued before the disable is revoked immediately even
                // though the signature itself stays valid. The fingerprint
                // binds the token to the current password hash: a renamed,
                // re-created or password-changed account cannot revive it.
                if let Some(user) = config.active_user(&username) {
                    if user_fingerprint(&user.password_hash) == fingerprint {
                        return Ok(Auth {
                            username,
                            issue_cookie: None,
                            via: "cookie",
                        });
                    }
                }
            }
        }
    }

    // Missing or invalid credentials are login attempts too, otherwise an
    // unauthenticated flood would grow the audit log without ever being
    // throttled.
    login_attempt(&client, config, limiter, now_ms)?;
    Err(AuthError::Unauthorized)
}

pub fn hash_command_password() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<12>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrypt_hashes_match_and_verify() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(hash.starts_with("scrypt$16384$"));
        assert!(verify_password("correct horse battery staple", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn cookies_round_trip_and_reject_tampering() {
        let now = 1_700_000_000_000;
        let fingerprint = user_fingerprint("scrypt$16384$salt$hash");
        let token = sign_cookie(
            "0123456789abcdef",
            "alice",
            &fingerprint,
            now / 1000 + 60,
            now,
        )
        .unwrap();
        assert_eq!(
            verify_cookie("0123456789abcdef", &token, now),
            Some(("alice".to_string(), fingerprint.clone()))
        );
        assert!(verify_cookie("0123456789abcdef", &(token.clone() + "x"), now).is_none());
        assert!(verify_cookie("fedcba9876543210", &token, now).is_none());
        assert!(verify_cookie("0123456789abcdef", &token, now + 61_000).is_none());
        // A different account state (new hash) yields a different binding.
        assert_ne!(fingerprint, user_fingerprint("scrypt$16384$other$hash"));
    }

    #[test]
    fn basic_auth_parses_colons_in_password() {
        let header = format!("Basic {}", STANDARD.encode("bob:pa:ss"));
        assert_eq!(
            parse_basic(&header),
            Some(("bob".to_string(), "pa:ss".to_string()))
        );
    }
}
