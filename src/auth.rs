use crate::config::Config;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use scrypt::{scrypt, Params};
use sha2::Sha256;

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
    let user = config.user(username)?;
    if verify_password(password, &user.password_hash) {
        Some(user.username.clone())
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

pub fn sign_cookie(
    secret: &str,
    username: &str,
    expires: i64,
    now_ms: i64,
) -> Result<String, String> {
    if expires * 1000 <= now_ms {
        return Err("expired".to_string());
    }
    let name = URL_SAFE_NO_PAD.encode(username.as_bytes());
    let payload = format!("{name}.{expires}");
    let mac = URL_SAFE_NO_PAD.encode(hmac(secret, &payload));
    Ok(format!("{payload}.{mac}"))
}

pub fn verify_cookie(secret: &str, token: &str, now_ms: i64) -> Option<String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let expires = parts[1].parse::<i64>().ok()?;
    if expires
        .checked_mul(1000)
        .map(|millis| millis <= now_ms)
        .unwrap_or(true)
    {
        return None;
    }
    let username = String::from_utf8(URL_SAFE_NO_PAD.decode(parts[0]).ok()?).ok()?;
    let expected = sign_cookie(secret, &username, expires, now_ms).ok()?;
    if constant_time_eq(expected.as_bytes(), token.as_bytes()) {
        Some(username)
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
}

pub fn authenticate(headers: &[(String, String)], config: &Config, now_ms: i64) -> Option<Auth> {
    let authorization = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.as_str());
    if let Some((username, password)) = authorization.and_then(parse_basic) {
        let user = verify_user(config, &username, &password)?;
        let expires = now_ms / 1000 + COOKIE_TTL_SECONDS;
        return Some(Auth {
            username: user,
            issue_cookie: sign_cookie(&config.secret, &username, expires, now_ms).ok(),
        });
    }
    let cookie_header = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value.as_str())?;
    let token = cookie_value(cookie_header, COOKIE_NAME)?;
    let username = verify_cookie(&config.secret, token, now_ms)?;
    config.user(&username)?;
    Some(Auth {
        username,
        issue_cookie: None,
    })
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
        let token = sign_cookie("0123456789abcdef", "alice", now / 1000 + 60, now).unwrap();
        assert_eq!(
            verify_cookie("0123456789abcdef", &token, now).as_deref(),
            Some("alice")
        );
        assert!(verify_cookie("0123456789abcdef", &(token.clone() + "x"), now).is_none());
        assert!(verify_cookie("fedcba9876543210", &token, now).is_none());
        assert!(verify_cookie("0123456789abcdef", &token, now + 61_000).is_none());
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
