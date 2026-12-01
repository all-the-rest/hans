//! SSO adapter: trusted reverse-proxy headers.
//!
//! Hans does not implement an identity provider itself. Authentik, Keycloak,
//! oauth2-proxy and similar products terminate OIDC and forward the
//! authenticated username in a header. This module validates that the request
//! really came from one of the configured proxies before the header is
//! trusted; a client connecting directly can never spoof it.

use serde_json::{Map, Value};
use std::net::IpAddr;

/// Header used when neither `sso.header` nor `sso.headers` is configured.
pub const DEFAULT_HEADER_NAME: &str = "X-Forwarded-User";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        let (address, prefix) = match trimmed.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (trimmed, None),
        };
        let addr: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid proxy address: {text}"))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix {
            Some(value) => value
                .parse::<u8>()
                .map_err(|_| format!("invalid proxy prefix: {text}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("invalid proxy prefix: {text}"));
        }
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, candidate: &IpAddr) -> bool {
        match (self.addr, *candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                prefix_match(&network.octets(), &candidate.octets(), self.prefix)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                prefix_match(&network.octets(), &candidate.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

fn prefix_match(network: &[u8], candidate: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    let bits = prefix % 8;
    if network[..full] != candidate[..full] {
        return false;
    }
    if bits == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - bits);
    network.get(full).map(|byte| byte & mask) == candidate.get(full).map(|byte| byte & mask)
}

pub fn trusted_proxy(proxies: &[IpNet], peer: Option<IpAddr>) -> bool {
    match peer {
        Some(peer) => proxies.iter().any(|proxy| proxy.contains(&peer)),
        None => false,
    }
}

/// Resolve the configured proxy header names from the raw `sso` config object.
/// Parsing lives here (not in config.rs) so the config module stays small.
///
/// Both `sso.header` (legacy, one name) and `sso.headers` (list) are accepted,
/// but specifying both is a hard error — there is no silent precedence.
pub fn parse_header_names(sso_input: Option<&Map<String, Value>>) -> Result<Vec<String>, String> {
    let legacy = sso_input.and_then(|sso| sso.get("header"));
    let multi = sso_input.and_then(|sso| sso.get("headers"));
    if legacy.is_some() && multi.is_some() {
        return Err("sso.header and sso.headers are mutually exclusive; use only one".to_string());
    }
    match (legacy, multi) {
        (Some(value), None) => {
            let name = value.as_str().ok_or("sso.header must be a string")?;
            check_header_name(name, "sso.header must be a valid HTTP header name")?;
            Ok(vec![name.to_string()])
        }
        (None, Some(value)) => {
            let values = value
                .as_array()
                .ok_or("sso.headers must be an array of strings")?;
            if values.is_empty() {
                return Err("sso.headers must not be empty".to_string());
            }
            let mut names: Vec<String> = Vec::with_capacity(values.len());
            for (index, value) in values.iter().enumerate() {
                let name = value
                    .as_str()
                    .ok_or_else(|| format!("sso.headers[{index}] must be a string"))?;
                check_header_name(
                    name,
                    &format!("sso.headers[{index}] must be a valid HTTP header name"),
                )?;
                if names.iter().any(|known| known.eq_ignore_ascii_case(name)) {
                    return Err("sso.headers must not contain duplicate header names".to_string());
                }
                names.push(name.to_string());
            }
            Ok(names)
        }
        (None, None) => Ok(vec![DEFAULT_HEADER_NAME.to_string()]),
        (Some(_), Some(_)) => unreachable!("conflicting keys are rejected above"),
    }
}

fn check_header_name(name: &str, message: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if valid {
        Ok(())
    } else {
        Err(message.to_string())
    }
}

/// Result of looking up the configured proxy header(s) in a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match<'a> {
    /// No configured header was present.
    Absent,
    /// A configured header appeared more than once, across all configured
    /// names (same name in a different case or two different aliases).
    Ambiguous,
    /// Exactly one configured header appeared exactly once.
    Single(&'a str),
}

/// One pass over all request headers: a second match anywhere is ambiguous,
/// even if it uses a different configured alias. Empty values are absent, but
/// still count as matches so an appended empty header cannot mask a real one.
pub fn header_user_from<'a>(headers: &'a [(String, String)], names: &[String]) -> Match<'a> {
    let mut found: Option<&'a str> = None;
    let mut count = 0;
    for (key, value) in headers {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(key)) {
            continue;
        }
        count += 1;
        if count > 1 {
            return Match::Ambiguous;
        }
        let value = value.trim();
        if !value.is_empty() {
            found = Some(value);
        }
    }
    match found {
        Some(value) => Match::Single(value),
        None => Match::Absent,
    }
}

/// Single-name wrapper kept for callers that have only one configured name.
pub fn header_user<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    match header_user_from(headers, &[name.to_string()]) {
        Match::Single(value) => Some(value),
        Match::Absent | Match::Ambiguous => None,
    }
}

/// Validate a forwarded username with the same rules as configured users.
pub fn valid_forwarded_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_and_configured_header_names() {
        assert_eq!(
            parse_header_names(None).unwrap(),
            vec![DEFAULT_HEADER_NAME.to_string()]
        );
        assert_eq!(
            parse_header_names(json!({"mode": "off", "header": "Remote-User"}).as_object())
                .unwrap(),
            vec!["Remote-User".to_string()]
        );
        assert_eq!(
            parse_header_names(json!({"headers": ["X-Forwarded-User", "Remote-User"]}).as_object())
                .unwrap(),
            vec!["X-Forwarded-User".to_string(), "Remote-User".to_string()]
        );
    }

    #[test]
    fn header_name_config_is_strict_even_when_mode_is_off() {
        assert_eq!(
            parse_header_names(json!({"header": "X-Auth", "headers": ["X-Auth"]}).as_object())
                .unwrap_err(),
            "sso.header and sso.headers are mutually exclusive; use only one"
        );
        for (input, expected) in [
            (json!({"header": 5}), "sso.header must be a string"),
            (
                json!({"headers": "X-Auth"}),
                "sso.headers must be an array of strings",
            ),
            (json!({"headers": []}), "sso.headers must not be empty"),
            (
                json!({"headers": ["X-Auth", 3]}),
                "sso.headers[1] must be a string",
            ),
            (
                json!({"headers": ["bad name"]}),
                "sso.headers[0] must be a valid HTTP header name",
            ),
            (
                json!({"header": ""}),
                "sso.header must be a valid HTTP header name",
            ),
            (
                json!({"headers": ["X-Auth", "x-auth"]}),
                "sso.headers must not contain duplicate header names",
            ),
        ] {
            let mut object = json!({"mode": "off"});
            object
                .as_object_mut()
                .unwrap()
                .extend(input.as_object().unwrap().clone());
            assert_eq!(
                parse_header_names(object.as_object()).unwrap_err(),
                expected
            );
        }
    }

    #[test]
    fn either_configured_name_is_accepted_in_any_order() {
        let names = vec!["X-Forwarded-User".to_string(), "Remote-User".to_string()];
        let first = vec![("x-forwarded-user".to_string(), "alice".to_string())];
        assert_eq!(header_user_from(&first, &names), Match::Single("alice"));
        let second = vec![("remote-user".to_string(), "bob".to_string())];
        assert_eq!(header_user_from(&second, &names), Match::Single("bob"));
        let reversed: Vec<String> = names.iter().rev().cloned().collect();
        assert_eq!(header_user_from(&first, &reversed), Match::Single("alice"));
        assert_eq!(header_user_from(&second, &reversed), Match::Single("bob"));
        let unknown = vec![("X-Other".to_string(), "mallory".to_string())];
        assert_eq!(header_user_from(&unknown, &names), Match::Absent);
    }

    #[test]
    fn duplicate_request_headers_are_ambiguous_across_all_names() {
        let names = vec!["X-Forwarded-User".to_string(), "Remote-User".to_string()];
        let same_name = vec![
            ("X-Forwarded-User".to_string(), "mallory".to_string()),
            ("x-forwarded-user".to_string(), "alice".to_string()),
        ];
        assert_eq!(header_user_from(&same_name, &names), Match::Ambiguous);
        let two_aliases = vec![
            ("X-Forwarded-User".to_string(), "mallory".to_string()),
            ("Remote-User".to_string(), "alice".to_string()),
        ];
        assert_eq!(header_user_from(&two_aliases, &names), Match::Ambiguous);
        let empty_and_value = vec![
            ("X-Forwarded-User".to_string(), " ".to_string()),
            ("Remote-User".to_string(), "alice".to_string()),
        ];
        assert_eq!(header_user_from(&empty_and_value, &names), Match::Ambiguous);
        let empty = vec![("X-Forwarded-User".to_string(), " ".to_string())];
        assert_eq!(header_user_from(&empty, &names), Match::Absent);
        assert_eq!(header_user(&same_name, "X-Forwarded-User"), None);
    }

    #[test]
    fn ipv4_and_ipv6_prefixes_match() {
        let local = IpNet::parse("127.0.0.1/32").unwrap();
        assert!(local.contains(&"127.0.0.1".parse().unwrap()));
        assert!(!local.contains(&"127.0.0.2".parse().unwrap()));

        let private = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(private.contains(&"10.20.30.40".parse().unwrap()));
        assert!(!private.contains(&"11.0.0.1".parse().unwrap()));

        let v6 = IpNet::parse("::1/128").unwrap();
        assert!(v6.contains(&"::1".parse().unwrap()));
        assert!(IpNet::parse("fd00::/8")
            .unwrap()
            .contains(&"fd12:3456::1".parse().unwrap()));
        assert!(IpNet::parse("127.0.0.1").is_ok());
        assert!(IpNet::parse("10.0.0.0/33").is_err());
        assert!(IpNet::parse("nope").is_err());
    }

    #[test]
    fn only_trusted_peers_are_accepted() {
        let proxies = vec![IpNet::parse("127.0.0.1/32").unwrap()];
        assert!(trusted_proxy(&proxies, Some("127.0.0.1".parse().unwrap())));
        assert!(!trusted_proxy(&proxies, Some("10.0.0.1".parse().unwrap())));
        assert!(!trusted_proxy(&proxies, None));
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let headers = vec![("x-forwarded-user".to_string(), "alice".to_string())];
        assert_eq!(header_user(&headers, "X-Forwarded-User"), Some("alice"));
        assert_eq!(header_user(&headers, "X-Other"), None);
        assert!(!valid_forwarded_username("-bad"));
        assert!(valid_forwarded_username("alice"));

        // A duplicated header is ambiguous and must not be trusted.
        let duplicated = vec![
            ("X-Forwarded-User".to_string(), "mallory".to_string()),
            ("X-Forwarded-User".to_string(), "alice".to_string()),
        ];
        assert_eq!(header_user(&duplicated, "X-Forwarded-User"), None);
    }

    #[test]
    fn repeated_forwarded_headers_are_rejected() {
        let headers = vec![
            ("X-Forwarded-User".to_string(), "mallory".to_string()),
            ("x-forwarded-user".to_string(), "alice".to_string()),
        ];
        assert_eq!(header_user(&headers, "X-Forwarded-User"), None);
    }
}
