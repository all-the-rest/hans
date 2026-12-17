//! SSRF-safe HTTPS egress for user-owned MCP servers (issue #103).
//!
//! The owner decided that a user may point their own server at *any* public
//! HTTPS endpoint. That is a deliberate widening over the operator allowlist,
//! so this module is the mandatory gate on both paths:
//!
//! * `validate_url` — structural checks at write time (no DNS);
//! * `agent_for` — resolve + validate + IP-pin at connect time, with redirects
//!   disabled, proxy environment variables ignored and bounded timeouts.
//!
//! Nothing here logs, returns or embeds a URL, credential or response body.
//! Every error is a fixed, content-free string. A DNS answer is accepted only
//! when *every* resolved address is a global unicast address; the connection
//! is pinned to one validated address, so a second (attacker-controlled)
//! lookup cannot redirect it to loopback or metadata (no DNS rebinding).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

/// Hard body cap for a single MCP HTTP response (user servers only).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// A structurally valid, public-only HTTPS target. Only the host and port are
/// kept: the raw URL is never logged or returned by this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Fixed errors. No input value is ever interpolated into them: a rejected
/// URL must not leak into an API response, audit row, event or log.
pub const ERR_SCHEME: &str = "user MCP server url must be https";
pub const ERR_HOST: &str = "user MCP server url has no host";
pub const ERR_USERINFO: &str = "user MCP server url must not contain credentials";
pub const ERR_FRAGMENT: &str = "user MCP server url must not contain a fragment";
pub const ERR_SHAPE: &str = "user MCP server url is malformed";
pub const ERR_HOST_SHAPE: &str = "user MCP server url has an invalid host";
pub const ERR_PRIVATE_LITERAL: &str = "user MCP server url host is not public";
pub const ERR_PORT: &str = "user MCP server url has an invalid port";
pub const ERR_RESOLVE: &str = "user MCP server url host could not be resolved";
pub const ERR_REDIRECT: &str = "user MCP server url redirect is not allowed";
pub const ERR_BODY: &str = "user MCP server response exceeds the body limit";

/// Reject loopback, private, link-local, CGNAT, metadata, documentation,
/// multicast, reserved and IPv4-mapped/translated IPv6 ranges. Only global
/// unicast space is allowed.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8, 10/8, 100.64/10 (CGNAT + cloud metadata), 127/8,
    // 169.254/16 (incl. 169.254.169.254), 172.16/12, 192.0.0/24,
    // 192.88.99/24, 192.168/16, 198.18/15, 224/4 multicast, 240/4 reserved.
    if o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 {
        return false;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return false;
    }
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return false;
    }
    // TEST-NET-1/2/3 are not routable global addresses.
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    let s = ip.segments();
    // IPv4-compatible (::a.b.c.d), NAT64 well-known prefix (64:ff9b::/96),
    // 6to4 (2002::/16), Teredo (2001::/32) and ORCHID (2001:10::/28) can all
    // embed a non-public IPv4 destination; reject the whole family.
    if s[0] == 0
        || (s[0] == 0x64 && s[1] == 0xff9b)
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)
    {
        return false;
    }
    // fc00::/7 unique-local, fe80::/10 link-local, ff00::/8 multicast,
    // 2001:db8::/32 documentation.
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xff00) == 0xff00 {
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0xdb8 {
        return false;
    }
    true
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Structural validation at write time. A literal private address is refused
/// here; a hostname is checked again after resolution at connect time.
pub fn validate_url(input: &str) -> Result<ValidatedUrl, String> {
    if input.is_empty()
        || input.len() > 2048
        || input.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ERR_SHAPE.to_string());
    }
    let rest = input.strip_prefix("https://").ok_or(ERR_SCHEME)?;
    if rest.contains('#') {
        return Err(ERR_FRAGMENT.to_string());
    }
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(ERR_USERINFO.to_string());
    }
    if authority.is_empty() {
        return Err(ERR_HOST.to_string());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (literal, after) = stripped.split_once(']').ok_or(ERR_HOST_SHAPE)?;
        let ip: IpAddr = literal.parse().map_err(|_| ERR_HOST_SHAPE)?;
        if !is_public_ip(ip) {
            return Err(ERR_PRIVATE_LITERAL.to_string());
        }
        let port = match after {
            "" => 443,
            value => value
                .strip_prefix(':')
                .and_then(|text| text.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or(ERR_PORT)?,
        };
        (literal.to_ascii_lowercase(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, value)) if !host.contains(':') => {
                let port = value
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or(ERR_PORT)?;
                (host, port)
            }
            _ => (authority, 443),
        };
        if !valid_host(host) {
            return Err(ERR_HOST_SHAPE.to_string());
        }
        // A dotted-quad host is a literal even without brackets.
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err(ERR_PRIVATE_LITERAL.to_string());
            }
        }
        (host.to_ascii_lowercase(), port)
    };
    Ok(ValidatedUrl {
        host,
        port,
        path_and_query: tail.to_string(),
    })
}

/// A custom ureq resolver: resolves once, refuses any non-public answer and
/// returns exactly one validated socket address. ureq connects to that address
/// while TLS still uses the original hostname for SNI and certificate checks.
fn pinned_resolver(host: String, port: u16) -> impl Fn(&str) -> std::io::Result<Vec<SocketAddr>> {
    move |netloc| {
        // ureq passes `host:port`, but for an IPv6 literal it keeps the
        // brackets (`[addr]:port`) while `ValidatedUrl` stores the stripped
        // literal. Normalize before comparing so a public literal is usable.
        let normalized = match netloc
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
        {
            Some((literal, suffix)) => format!("{literal}{suffix}"),
            None => netloc.to_string(),
        };
        let expected = format!("{host}:{port}");
        if normalized.to_ascii_lowercase() != expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ERR_RESOLVE,
            ));
        }
        let addresses = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::PermissionDenied, ERR_RESOLVE))?;
        let mut pinned = None;
        for address in addresses {
            if !is_public_ip(address.ip()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    ERR_RESOLVE,
                ));
            }
            if pinned.is_none() {
                pinned = Some(address);
            }
        }
        pinned
            .map(|address| vec![address])
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, ERR_RESOLVE))
    }
}

/// Build the hardened HTTP agent for one validated user server. Redirects are
/// disabled (a redirect target would bypass the pinned address), the proxy
/// environment is explicitly ignored, and both connect and overall timeouts
/// are bounded.
pub fn agent_for(target: &ValidatedUrl, timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout)
        .timeout_connect(timeout)
        .redirects(0)
        .try_proxy_from_env(false)
        .resolver(pinned_resolver(target.host.clone(), target.port))
        .build()
}

/// Read one HTTP response with a hard byte cap. Returns the fixed body error
/// when the limit is exceeded; the response text never appears in the error.
pub fn read_capped(response: ureq::Response) -> Result<String, String> {
    use std::io::Read;
    let mut limited = response.into_reader().take(MAX_RESPONSE_BYTES as u64 + 1);
    let mut bytes = Vec::with_capacity(MAX_RESPONSE_BYTES.min(64 * 1024));
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| ERR_BODY.to_string())?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ERR_BODY.to_string());
    }
    String::from_utf8(bytes).map_err(|_| ERR_BODY.to_string())
}

#[cfg(test)]
#[path = "mcp_egress_tests.rs"]
mod tests;
