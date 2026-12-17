use super::*;
use tear_pbt::prelude::*;

#[test]
fn rejects_non_https_userinfo_fragment_and_private_literals() {
    for bad in [
        "http://example.com/mcp",
        "https://user:pw@example.com/mcp",
        "https://example.com/mcp#frag",
        "https://127.0.0.1/mcp",
        "https://[::1]/mcp",
        "https://169.254.169.254/latest",
        "https://10.0.0.1/mcp",
        "https://100.100.100.200/mcp",
        "https://192.168.1.1/mcp",
        "https://172.16.0.1/mcp",
        "https://[fd00::1]/mcp",
        "https://[::ffff:127.0.0.1]/mcp",
        "https://example.com:0/mcp",
        "https://exa mple.com/mcp",
        "ftp://example.com/mcp",
    ] {
        assert!(validate_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn accepts_public_https_targets_and_keeps_only_host_port() {
    let target = validate_url("https://mcp.example.com:8443/v1?a=b").unwrap();
    assert_eq!(target.host, "mcp.example.com");
    assert_eq!(target.port, 8443);
    assert_eq!(target.path_and_query, "/v1?a=b");
    let default_port = validate_url("https://mcp.example.com/mcp").unwrap();
    assert_eq!(default_port.port, 443);
}

#[test]
fn ip_classification_covers_ssrf_ranges() {
    for bad in [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.31.255.255",
        "192.0.0.1",
        "192.168.0.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "64:ff9b::a00:1",
        "2002:0a00:0001::",
        "2001:10::1",
        "::ffff:10.0.0.1",
    ] {
        let ip: IpAddr = bad.parse().unwrap();
        assert!(!is_public_ip(ip), "{bad}");
    }
    for good in [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = good.parse().unwrap();
        assert!(is_public_ip(ip), "{good}");
    }
}

#[test]
fn errors_never_echo_input() {
    let secret = "marker-secret-7f42";
    let error = validate_url(&format!("https://user:{secret}@example.com/mcp")).unwrap_err();
    assert_eq!(error, ERR_USERINFO);
    assert!(!error.contains(secret));
}

#[test]
fn property_public_ips_are_not_in_private_ranges() {
    // Deterministic companion: a fast sanity check that runs in the unit
    // suite even when the property runner is unavailable.
    for last in 0u8..=255 {
        let public = is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, last)));
        assert!(public);
    }
    for last in 0u8..=255 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
        assert!(!is_public_ip(ip));
    }
}

#[tear_pbt::test]
fn generated_ipv4_classification_matches_the_range_rules() {
    property(
        (
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
        ),
        |cx, (a, b, c, _d)| {
            cx.collect("user-mcp-egress-ipv4");
            let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, 7));
            let non_public = a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192
                    && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99) || b == 168))
                || (a == 198 && ((18..=19).contains(&b) || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113);
            prop_assert_eq!(is_public_ip(ip), !non_public);
        },
    )
    .check();
}

#[test]
fn pinned_resolver_accepts_a_bracketed_public_ipv6_literal() {
    let resolver = pinned_resolver("2606:4700:4700::1111".to_string(), 443);
    // ureq passes `[addr]:port` for literals; the resolver must normalize it.
    let addresses = resolver("[2606:4700:4700::1111]:443").unwrap();
    assert_eq!(addresses.len(), 1);
    assert_eq!(
        addresses[0].ip(),
        "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
    );
    assert_eq!(addresses[0].port(), 443);
    // A different host is never resolved, even if it would be public.
    assert!(resolver("[2606:4700:4700::2222]:443").is_err());
    assert!(resolver("example.com:443").is_err());
}

#[test]
fn pinned_resolver_refuses_a_non_public_ipv6_literal() {
    let resolver = pinned_resolver("::1".to_string(), 443);
    assert!(resolver("[::1]:443").is_err());
    let resolver = pinned_resolver("fd00::1".to_string(), 443);
    assert!(resolver("[fd00::1]:443").is_err());
}

#[tear_pbt::test]
fn generated_urls_never_echo_their_content_in_errors() {
    property(gens::string(), |cx, marker| {
        cx.collect("user-mcp-egress-errors");
        // `gens::string()` can yield "" (making `error.contains("")`
        // trivially true) and can contain `/`/`?`, which would end the
        // authority before the `@` and make a *valid* URL. Prefix a digit
        // (no fixed error string contains one) and drop the separators so
        // the userinfo is always seen and the URL always fails.
        let marker = format!("9{}", marker.replace(['/', '?'], ""));
        let url = format!("https://user:{marker}@example.com/mcp");
        let error = validate_url(&url).expect_err("userinfo is never a valid user MCP url");
        prop_assert!(error.starts_with("user MCP server url "));
        prop_assert!(!error.contains(&marker));
    })
    .check();
}
