//! SSO adapter: trusted reverse-proxy headers.
//!
//! Hans does not implement an identity provider itself. Authentik, Keycloak,
//! oauth2-proxy and similar products terminate OIDC and forward the
//! authenticated username in a header. This module validates that the request
//! really came from one of the configured proxies before the header is
//! trusted; a client connecting directly can never spoof it.

use std::net::IpAddr;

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

pub fn header_user<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut matches = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let (_, value) = matches.next()?;
    // A proxy that appends instead of replacing would let a client-supplied
    // header win. Treat repeated headers as untrusted rather than picking one.
    if matches.next().is_some() {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then_some(value)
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
