//! URL validation for API-created operator MCP servers (#62), split from
//! `mcp_admin.rs` (ratchet). Shared with the proposal echo filter (#93).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// URL rule for API creation (stricter than the operator file, which
/// accepts any http(s) URL): https anywhere, http only to loopback / LAN
/// targets; never URL credentials, whitespace, or a fragment. Shared with the
/// proposal echo filter (#93), which must drop an invalid URL before it is
/// streamed.
pub(crate) fn valid_create_url(url: &str) -> bool {
    if url.is_empty() || url.len() > 2048 || url.contains('#') {
        return false;
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Some(host) = authority_host(authority) else {
        return false;
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return false;
    }
    scheme == "https" || is_loopback_or_lan(&host)
}

fn authority_host(authority: &str) -> Option<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(host.to_string());
    }
    match authority.split_once(':') {
        None => Some(authority.to_string()),
        Some((host, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                None
            } else {
                Some(host.to_string())
            }
        }
    }
}

fn is_loopback_or_lan(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        // Link-local (169.254.0.0/16, fe80::/10) is deliberately excluded:
        // it reaches cloud metadata endpoints (169.254.169.254) from
        // hosts that run an API admin here, so `http` creation must
        // never target it.
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || is_cgnat(v4),
            IpAddr::V6(v6) => v6.is_loopback() || is_unique_local(v6),
        };
    }
    // A single-label hostname can only resolve inside the operator's own
    // network (intranet DNS / hosts file), never to the public internet.
    !lower.contains('.')
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let [first, second, ..] = v4.octets();
    first == 100 && (64..=127).contains(&second)
}

fn is_unique_local(v6: Ipv6Addr) -> bool {
    // fc00::/7
    v6.segments()[0] & 0xfe00 == 0xfc00
}

#[cfg(test)]
mod create_url_tests {
    use super::valid_create_url;

    #[test]
    fn http_create_rejects_link_local_targets() {
        // #70 F5: link-local reaches cloud metadata (169.254.169.254)
        // and other hop-local services; http creation must refuse it.
        assert!(!valid_create_url("http://169.254.169.254/latest/meta-data"));
        assert!(!valid_create_url("http://169.254.1.1/mcp"));
        assert!(!valid_create_url("http://[fe80::1]/mcp"));
        assert!(valid_create_url("http://127.0.0.1:8080/mcp"));
        assert!(valid_create_url("http://10.0.0.5/mcp"));
        assert!(valid_create_url("https://mcp.example.com/mcp"));
    }
}
