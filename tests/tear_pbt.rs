//! Quick tear property tests hunting for bugs in pure, high-risk helpers.
//! Pass 1: stateless properties only, except the rate-limiter sequence at the
//! end, where per-key success counts at a frozen instant are the minimum
//! oracle state needed. No shadow implementations: assertions are stated
//! rules (round-trips, boundaries, rejection) over the real code.

use hans::auth::{parse_basic, sign_cookie, user_fingerprint, verify_cookie};
use hans::browser::cdp::{encode_ws_frame, parse_ws_frame, WsFrame};
use hans::cron::{parse, parse_at, parse_tz};
use hans::crypto::{decode_key, encode_key, Crypto};
use hans::http_path::decode_segment;
use hans::ratelimit::RateLimiter;
use hans::sso::{header_user_from, IpNet, Match};
use hans::update::Version;
use std::net::IpAddr;
use tear_pbt::prelude::*;

// ---------- cron: DOM/DOW semantics ----------

fn at(text: &str) -> i64 {
    parse_at(text).unwrap() / 1000
}

#[tear_pbt::test]
fn cron_stepped_dom_fires_on_stepped_days_only() {
    property(
        (
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
            gens::u32_range(7..=28),
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
        ),
        |cx, (minute, hour, anchor_day, anchor_minute, anchor_hour)| {
            cx.collect("stepped-dom");
            // `*/2` in day-of-month (from day 1) with `*` weekday must fire
            // only on odd days. Expected is the first odd-day candidate at
            // h:m strictly after the generated anchor, enumerated over the
            // known Dec 2026 / Jan 2027 calendar.
            let expr = format!("{minute} {hour} */2 * *");
            let from = at(&format!(
                "2026-12-{anchor_day:02}T{anchor_hour:02}:{anchor_minute:02}:00Z"
            ));
            let due = parse(&expr).unwrap().next_after(from).unwrap();
            let mut days: Vec<(u32, u32)> = (anchor_day..=31).map(|d| (12, d)).collect();
            days.extend((1..=31).map(|d| (1, d)));
            let candidates: Vec<String> = days
                .into_iter()
                .filter(|(_, day)| day % 2 == 1)
                .map(|(month, day)| {
                    let year = if month == 12 { 2026 } else { 2027 };
                    format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:00Z")
                })
                .collect();
            let expect = candidates
                .iter()
                .map(|c| at(c))
                .find(|candidate| *candidate > from)
                .unwrap();
            prop_assert_eq!(
                due,
                expect,
                "{expr} from day {anchor_day} {anchor_hour:02}:{anchor_minute:02}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn cron_both_dom_and_dow_restricted_use_or() {
    property(
        (
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
            gens::u32_range(7..=28),
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
        ),
        |cx, (minute, hour, anchor_day, anchor_minute, anchor_hour)| {
            cx.collect("dom-dow-or");
            // Standard 5-field cron: when both day-of-month and day-of-week
            // are restricted, the job fires when EITHER matches. Expected is
            // the first candidate (the 15th, or a Monday: Dec 7/14/21/28
            // 2026, Jan 4/11/18/25 2027) at h:m strictly after the anchor,
            // enumerated over the known calendar.
            let expr = format!("{minute} {hour} 15 * 1");
            let from = at(&format!(
                "2026-12-{anchor_day:02}T{anchor_hour:02}:{anchor_minute:02}:00Z"
            ));
            let due = parse(&expr).unwrap().next_after(from).unwrap();
            let mut dates: Vec<String> = Vec::new();
            for day in anchor_day..=31 {
                if day == 15 || (7..=28).contains(&day) && (day - 7) % 7 == 0 {
                    dates.push(format!("2026-12-{day:02}T{hour:02}:{minute:02}:00Z"));
                }
            }
            for day in 1..=31u32 {
                if day == 15 || [4, 11, 18, 25].contains(&day) {
                    dates.push(format!("2027-01-{day:02}T{hour:02}:{minute:02}:00Z"));
                }
            }
            let expect = dates
                .iter()
                .map(|c| at(c))
                .find(|candidate| *candidate > from)
                .unwrap();
            prop_assert_eq!(
                due,
                expect,
                "{expr} from day {anchor_day} {anchor_hour:02}:{anchor_minute:02}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn cron_stepped_dow_fires_on_stepped_weekdays_only() {
    property(
        (
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
            gens::u32_range(13..=20),
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
        ),
        |cx, (minute, hour, anchor_day, anchor_minute, anchor_hour)| {
            cx.collect("stepped-dow");
            // `*/2` in day-of-week (from Sunday=0) fires Sun/Tue/Thu/Sat.
            // Dec 13 2026 is a Sunday; Jan 1 2027 is a Friday (dow 5).
            let expr = format!("{minute} {hour} * * */2");
            let from = at(&format!(
                "2026-12-{anchor_day:02}T{anchor_hour:02}:{anchor_minute:02}:00Z"
            ));
            let due = parse(&expr).unwrap().next_after(from).unwrap();
            let mut dates: Vec<String> = Vec::new();
            for day in 13..=31u32 {
                if (day - 13) % 7 % 2 == 0 {
                    dates.push(format!("2026-12-{day:02}T{hour:02}:{minute:02}:00Z"));
                }
            }
            for day in 1..=20u32 {
                if (5 + day - 1) % 7 % 2 == 0 {
                    dates.push(format!("2027-01-{day:02}T{hour:02}:{minute:02}:00Z"));
                }
            }
            let expect = dates
                .iter()
                .map(|c| at(c))
                .find(|candidate| *candidate > from)
                .unwrap();
            prop_assert_eq!(
                due,
                expect,
                "{expr} from day {anchor_day} {anchor_hour:02}:{anchor_minute:02}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn cron_next_after_is_strictly_later_and_aligned() {
    property(
        (
            gens::u32_range(0..=59),
            gens::u32_range(0..=23),
            gens::i64_range(0..=1_900_000_000),
        ),
        |cx, (minute, hour, from)| {
            cx.collect("next-after");
            let expr = format!("{minute} {hour} * * *");
            let due = parse(&expr).unwrap().next_after(from).unwrap();
            prop_assert!(due > from, "{expr} from {from} gave {due}");
            prop_assert_eq!(due.rem_euclid(60), 0);
            prop_assert_eq!(due.rem_euclid(86_400), (hour * 3600 + minute * 60) as i64);
            prop_assert!(due - from <= 86_400, "daily cron skipped a day");
        },
    )
    .check();
}

// ---------- cron timestamps ----------

#[tear_pbt::test]
fn parse_at_keeps_fractional_seconds() {
    property(
        (
            gens::i64_range(1970..=2100),
            gens::u32_range(1..=12),
            gens::u32_range(1..=28),
            gens::u32_range(0..=23),
            gens::u32_range(0..=59),
            gens::u32_range(0..=59),
            gens::u32_range(1..=999),
        ),
        |cx, (y, mo, d, h, mi, s, frac)| {
            cx.collect("fraction");
            let base = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
            let whole = parse_at(&format!("{base}Z")).unwrap();
            let with_frac = parse_at(&format!("{base}.{frac:03}Z")).unwrap();
            prop_assert_eq!(with_frac, whole + frac as i64, "{base}.{frac:03}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn parse_at_rejects_out_of_range_clock_fields() {
    property(
        (
            gens::i64_range(-9..=29),
            gens::i64_range(-9..=70),
            gens::i64_range(-9..=70),
        ),
        |cx, (h, mi, s)| {
            cx.collect("clock-fields");
            let text = format!("2026-12-07T{h:02}:{mi:02}:{s:02}Z");
            let valid = (0..=23).contains(&h) && (0..=59).contains(&mi) && (0..=59).contains(&s);
            prop_assert_eq!(parse_at(&text).is_ok(), valid, "{text}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn parsers_never_panic_on_arbitrary_text() {
    property(gens::string().max_len(32), |cx, text| {
        cx.collect("arbitrary-text");
        let _ = parse_at(&text);
        let _ = parse_tz(&text);
        let _ = parse(&text);
        let _ = IpNet::parse(&text);
        let _ = decode_segment(&text);
    })
    .check();
}

#[tear_pbt::test]
fn parse_at_never_panics_on_near_valid_unicode_timestamps() {
    property(
        gens::constant_from(['é', '€', 'Ā', '0', '9', '+', '-', ' ']),
        |cx, ch| {
            cx.collect("near-valid-unicode");
            // A multi-byte character straddling the seconds field boundary.
            let _ = parse_at(&format!("2026-12-07T01:00:0{ch}Z"));
            let _ = parse_at(&format!("2026-12-07T01:00:{ch}0Z"));
            let _ = parse_at(&format!("2026-12-07T01:00:00{ch}Z"));
        },
    )
    .check();
}

#[tear_pbt::test]
fn parse_tz_round_trips_its_offset() {
    property(
        (
            gens::bool(),
            gens::i32_range(0..=23),
            gens::i32_range(0..=59),
        ),
        |cx, (negative, h, m)| {
            cx.collect("tz");
            let sign = if negative { '-' } else { '+' };
            let text = format!("{sign}{h:02}:{m:02}");
            let offset = (h * 3600 + m * 60) * if negative { -1 } else { 1 };
            let tz = parse_tz(&text).unwrap();
            prop_assert_eq!(tz.offset_secs(), offset, "{text}");
            let again = parse_tz(&tz.as_str()).unwrap();
            prop_assert_eq!(again.offset_secs(), offset, "{text} via {}", tz.as_str());
        },
    )
    .check();
}

// ---------- SSO CIDR + headers ----------

fn v4() -> Gen<IpAddr> {
    gens::vec(gens::u8_range(0..=255), 4)
        .map(|b| IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])))
}

#[tear_pbt::test]
fn ipnet_contains_itself_and_respects_prefix_bounds() {
    property(
        (v4(), v4(), gens::u8_range(0..=32), gens::u8_range(0..=31)),
        |cx, (addr, other, prefix, flip_pos)| {
            cx.collect("ipnet");
            let net = IpNet::parse(&format!("{addr}/{prefix}")).unwrap();
            prop_assert!(net.contains(&addr), "{addr}/{prefix}");
            // Flipping one bit inside the prefix leaves the network;
            // flipping one bit past it stays inside.
            if let IpAddr::V4(ip) = addr {
                let mut octets = ip.octets();
                octets[(flip_pos / 8) as usize] ^= 1u8 << (7 - (flip_pos % 8));
                let flipped = IpAddr::V4(std::net::Ipv4Addr::from(octets));
                prop_assert_eq!(
                    net.contains(&flipped),
                    flip_pos >= prefix,
                    "{addr}/{prefix} flip bit {flip_pos} -> {flipped}"
                );
            }
            if prefix == 0 {
                prop_assert!(net.contains(&other), "/0 must contain every IPv4 peer");
            }
            if prefix == 32 {
                prop_assert_eq!(net.contains(&other), other == addr, "{addr}/32");
            }
            let v6: IpAddr = "::1".parse().unwrap();
            prop_assert!(!net.contains(&v6), "IPv4 net must not contain IPv6");
        },
    )
    .check();
}

#[tear_pbt::test]
fn ipnet_rejects_prefix_past_the_family_max() {
    property((v4(), gens::u8_range(33..=255)), |cx, (addr, prefix)| {
        cx.collect("ipnet-prefix");
        prop_assert!(
            IpNet::parse(&format!("{addr}/{prefix}")).is_err(),
            "{addr}/{prefix}"
        );
    })
    .check();
}

#[tear_pbt::test]
fn sso_header_lookup_is_order_and_case_insensitive() {
    let names = vec!["X-Forwarded-User".to_string(), "Remote-User".to_string()];
    let key = gens::constant_from([
        "X-Forwarded-User",
        "x-forwarded-user",
        "REMOTE-USER",
        "Remote-User",
        "X-Other",
    ]);
    let headers = gens::vec(gens::tuple((key, gens::string().max_len(10))), 0..=6);
    property(headers, |cx, headers| {
        cx.collect("sso-headers");
        let owned: Vec<(String, String)> = headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let base = header_user_from(&owned, &names);
        let mut reversed = owned.clone();
        reversed.reverse();
        prop_assert_eq!(
            header_user_from(&reversed, &names),
            base,
            "order changed result"
        );
        let upper: Vec<(String, String)> = owned
            .iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v.clone()))
            .collect();
        prop_assert_eq!(
            header_user_from(&upper, &names),
            base,
            "case changed result"
        );
        let mut with_extra = owned.clone();
        with_extra.push(("X-Unknown".to_string(), "mallory".to_string()));
        prop_assert_eq!(
            header_user_from(&with_extra, &names),
            base,
            "unconfigured header changed result"
        );
        if let Match::Single(value) = base {
            prop_assert!(!value.is_empty());
            let matches: Vec<&str> = owned
                .iter()
                .filter(|(k, _)| names.iter().any(|n| n.eq_ignore_ascii_case(k)))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())
                .collect();
            prop_assert_eq!(matches, vec![value], "single must be the one present value");
        }
    })
    .check();
}

// ---------- auth cookies + Basic ----------

#[tear_pbt::test]
fn cookie_round_trips_and_expires_at_its_boundary() {
    property(
        (
            gens::string().max_len(24),
            gens::i64_range(1..=100_000),
            gens::i64_range(0..=100_000),
        ),
        |cx, (user, ttl_s, advance_s)| {
            cx.collect("cookie");
            let now = 1_700_000_000_000; // fixed signing instant
            let expires = now / 1000 + ttl_s;
            let fingerprint = user_fingerprint("scrypt$16384$salt$hash");
            let token = sign_cookie(
                "0123456789abcdef0123456789abcdef",
                &user,
                &fingerprint,
                expires,
                now,
            )
            .unwrap();
            let at_ms = now + advance_s * 1000;
            let should_hold = advance_s < ttl_s;
            prop_assert_eq!(
                verify_cookie("0123456789abcdef0123456789abcdef", &token, at_ms)
                    .map(|(name, _)| name)
                    .as_deref(),
                should_hold.then_some(user.as_str()),
                "user={user:?} ttl={ttl_s} advance={advance_s}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn cookie_any_single_byte_tamper_is_rejected() {
    property(
        (
            gens::string().max_len(16),
            gens::usize_range(0..=200),
            gens::u8_range(32..=126),
        ),
        |cx, (user, index, replacement)| {
            cx.collect("cookie-tamper");
            assume!(index < 128);
            let now = 1_700_000_000_000;
            let fingerprint = user_fingerprint("scrypt$16384$salt$hash");
            let token = sign_cookie(
                "s3cr3t-s3cr3t-s3cr3t",
                &user,
                &fingerprint,
                now / 1000 + 3600,
                now,
            )
            .unwrap();
            assume!(index < token.len());
            let mut bytes = token.into_bytes();
            if bytes[index] == replacement {
                return;
            }
            bytes[index] = replacement;
            let tampered = String::from_utf8(bytes).unwrap();
            prop_assert!(
                verify_cookie("s3cr3t-s3cr3t-s3cr3t", &tampered, now).is_none(),
                "tampered token verified: {tampered}"
            );
        },
    )
    .check();
}

#[tear_pbt::test]
fn basic_auth_round_trips() {
    property(
        (
            gens::string_of(gens::constant_from(['a', 'b', '1', '_', '-']), 0..=12),
            gens::string().max_len(20),
            gens::constant_from(["Basic", "basic", "BASIC", "bAsIc"]),
        ),
        |cx, (user, password, scheme)| {
            cx.collect("basic");
            use base64::Engine;
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
            let header = format!("{scheme} {encoded}");
            prop_assert_eq!(
                parse_basic(&header),
                Some((user.clone(), password.clone())),
                "{header:?}"
            );
        },
    )
    .check();
}

// ---------- crypto ----------

#[tear_pbt::test]
fn crypto_round_trips_and_binds_to_the_user() {
    property(
        (
            gens::string().max_len(24),
            gens::string().max_len(24),
            gens::string().max_len(40),
        ),
        |cx, (user, other, plaintext)| {
            cx.collect("crypto");
            let crypto = Crypto::new([7u8; 32]);
            let sealed = crypto.encrypt(&user, &plaintext).unwrap();
            prop_assert_eq!(crypto.decrypt(&user, &sealed).unwrap(), plaintext);
            if !plaintext.is_empty() {
                assume!(other != user);
                prop_assert!(
                    crypto.decrypt(&other, &sealed).is_err(),
                    "sealed for {user:?} opened as {other:?}"
                );
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn crypto_tamper_never_yields_different_plaintext() {
    property(
        (
            gens::string().max_len(12),
            gens::string().max_len(20),
            gens::usize_range(0..=120),
        ),
        |cx, (user, plaintext, index)| {
            cx.collect("crypto-tamper");
            assume!(!plaintext.is_empty());
            let crypto = Crypto::new([9u8; 32]);
            let sealed = crypto.encrypt(&user, &plaintext).unwrap();
            // Tampering inside the `hans1:` magic itself is the documented
            // legacy-plaintext fallback, so only tamper the sealed body.
            assume!(index >= 6 && index < sealed.len());
            let mut bytes = sealed.into_bytes();
            bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
            let tampered = String::from_utf8(bytes).unwrap();
            if let Ok(opened) = crypto.decrypt(&user, &tampered) {
                prop_assert_eq!(opened, plaintext, "tamper produced different plaintext");
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn encryption_key_codec_round_trips_only_32_byte_keys() {
    property(
        (
            gens::bytes_len(32),
            gens::vec(gens::u8_range(0..=255), 0..=40),
        ),
        |cx, (key_bytes, other)| {
            cx.collect("key-codec");
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);
            prop_assert_eq!(decode_key(&encode_key(&key)).unwrap(), key);
            if other.len() != 32 {
                use base64::Engine;
                let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&other);
                prop_assert!(
                    decode_key(&text).is_err(),
                    "{}-byte key accepted",
                    other.len()
                );
            }
        },
    )
    .check();
}

// ---------- path segment decoding ----------

#[tear_pbt::test]
fn decode_segment_reverses_percent_encoding() {
    let bytes = gens::vec(gens::u8_range(0..=255), 0..=16);
    property(bytes, |cx, bytes| {
        cx.collect("pct");
        let encoded: String = bytes.iter().map(|b| format!("%{b:02X}")).collect();
        prop_assert_eq!(decode_segment(&encoded), String::from_utf8(bytes).ok());
    })
    .check();
}

#[tear_pbt::test]
fn decode_segment_rejects_bad_escapes() {
    property(
        gens::string_of(gens::constant_from(['G', 'H', 'Z', 'g', 'z']), 0..=4),
        |cx, suffix| {
            cx.collect("bad-escape");
            prop_assert_eq!(decode_segment(&format!("%{suffix}")), None, "%{suffix}");
            prop_assert_eq!(decode_segment("%"), None);
            prop_assert_eq!(decode_segment("%1"), None);
        },
    )
    .check();
}

// ---------- versions ----------

fn version() -> Gen<Version> {
    let ident = gens::one_of([
        gens::u64_range(0..=99).map(|n| n.to_string()),
        gens::string_of(gens::constant_from(['a', 'b', 'x', '1']), 1..=4).map(|s| format!("a{s}")),
    ]);
    gens::tuple((
        gens::u64_range(0..=20),
        gens::u64_range(0..=20),
        gens::u64_range(0..=20),
        gens::option(gens::vec(ident, 1..=3)),
    ))
    .map(|(major, minor, patch, pre)| Version {
        major,
        minor,
        patch,
        prerelease: pre.map(|parts| parts.join(".")),
    })
}

#[tear_pbt::test]
fn version_parse_round_trips_and_newer_is_antisymmetric() {
    property((version(), version()), |cx, (a, b)| {
        cx.collect("version");
        let render = |v: &Version| {
            let core = format!("{}.{}.{}", v.major, v.minor, v.patch);
            match &v.prerelease {
                Some(pre) => format!("v{core}-{pre}"),
                None => core,
            }
        };
        prop_assert_eq!(Version::parse(&render(&a)).unwrap(), a, "{}", render(&a));
        prop_assert!(!a.is_newer_than(&a), "a version is not newer than itself");
        prop_assert!(
            !(a.is_newer_than(&b) && b.is_newer_than(&a)),
            "{} and {} both newer",
            render(&a),
            render(&b)
        );
        if a != b {
            prop_assert!(
                a.is_newer_than(&b) != b.is_newer_than(&a),
                "distinct versions with no ordering: {} vs {}",
                render(&a),
                render(&b)
            );
        }
    })
    .check();
}

// ---------- rate limiter: frozen-instant sequence (minimal oracle) ----------

#[tear_pbt::test]
fn rate_limiter_at_frozen_instant_never_exceeds_capacity_per_key() {
    // Fixed capacity 2, window 1000ms, clock frozen at 0: between resets a
    // key can succeed at most twice, keys are independent, reset restores.
    let op = gens::tuple((gens::u8_range(0..=2), gens::bool()));
    property(gens::vec(op, 0..=24), |cx, ops| {
        cx.collect("limiter-frozen");
        let limiter = RateLimiter::new();
        let mut successes_since_reset = [0u32; 3];
        for (key_idx, reset) in ops {
            let key = format!("k{key_idx}");
            if reset {
                limiter.reset(&key);
                successes_since_reset[key_idx as usize] = 0;
                continue;
            }
            let before = successes_since_reset[key_idx as usize];
            match limiter.check(&key, 2, 1000, 0) {
                Ok(()) => {
                    prop_assert!(
                        before < 2,
                        "{key} succeeded {} times at capacity 2",
                        before + 1
                    );
                    successes_since_reset[key_idx as usize] += 1;
                }
                Err(retry_ms) => {
                    prop_assert_eq!(before, 2, "{key} rejected after only {before} successes");
                    prop_assert!(retry_ms > 0 && retry_ms <= 1000, "retry {retry_ms}");
                }
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn rate_limiter_refills_one_token_per_window_over_capacity() {
    property(gens::u32_range(1..=3), |cx, half_units| {
        cx.collect("limiter-refill");
        let max = half_units * 2; // even capacity, so half a window refills max/2
        let window = 60_000u64;
        let limiter = RateLimiter::new();
        for _ in 0..max {
            prop_assert!(limiter.check("k", max, window, 0).is_ok());
        }
        prop_assert!(limiter.check("k", max, window, 0).is_err());
        let half = window / 2;
        for i in 0..max / 2 {
            prop_assert!(
                limiter.check("k", max, window, half).is_ok(),
                "missing refill token {i}"
            );
        }
        prop_assert!(
            limiter.check("k", max, window, half).is_err(),
            "more tokens than one half-window refill"
        );
        // One more half-window earns another max/2 tokens (the last check
        // above pinned `last_ms` at `half`), and a full window after that
        // earns a whole fresh capacity.
        for _ in 0..max / 2 {
            prop_assert!(limiter.check("k", max, window, window).is_ok());
        }
        prop_assert!(limiter.check("k", max, window, window).is_err());
        for _ in 0..max {
            prop_assert!(limiter.check("k", max, window, 2 * window).is_ok());
        }
        prop_assert!(limiter.check("k", max, window, 2 * window).is_err());
    })
    .check();
}

// ---------- headless browser (#91): URL policy + RFC 6455 framing ----------

#[tear_pbt::test]
fn browser_url_policy_is_stable_under_generated_hosts_and_paths() {
    property(
        (
            gens::string_of(gens::constant_from(['a', 'b', '0', '-', '.']), 1..=12),
            gens::string_of(gens::constant_from(['a', 'b', '0', '/', '?', '=']), 0..=12),
        ),
        |cx, (host, path)| {
            cx.collect("browser-url");
            let url = format!("https://{host}/{path}");
            if !host.starts_with('.') && !host.ends_with('.') && !host.contains("..") {
                prop_assert!(hans::browser::validate_browser_url(&url).is_ok(), "{url}");
            }
            let credentials = format!("https://user:pass@{host}/");
            prop_assert!(hans::browser::validate_browser_url(&credentials).is_err());
            prop_assert!(hans::browser::validate_browser_url("about:blank").is_ok());
        },
    )
    .check();
}

#[tear_pbt::test]
fn websocket_frames_roundtrip_for_generated_payloads() {
    property(
        gens::vec(gens::u8_range(0..=255), 0..=300),
        |cx, payload| {
            cx.collect("ws-frame");
            let frame = WsFrame {
                fin: true,
                opcode: 0x1,
                payload: payload.clone(),
            };
            let encoded = encode_ws_frame(&frame, Some([1, 2, 3, 4])).unwrap();
            let (parsed, used) = parse_ws_frame(&encoded, false).unwrap().unwrap();
            prop_assert_eq!(used, encoded.len());
            prop_assert_eq!(parsed.payload, payload);
            // Server->client frames must be unmasked.
            prop_assert!(parse_ws_frame(&encoded, true).is_err());
        },
    )
    .check();
}

// ---------- prompt guidance (#104) and job metadata (#101) ----------

#[tear_pbt::test]
fn prompt_guidance_selection_and_override_are_deterministic() {
    use hans::prompt_variants::{builtin_guidance, family_for, guidance};
    property(
        (
            gens::string().max_len(24),
            gens::string().max_len(24),
            gens::string().max_len(24),
            gens::bool(),
        ),
        |cx, (model_id, alias, override_text, has_override)| {
            cx.collect("prompt-guidance");
            // Matching folds ASCII case only, so an upper-cased id selects
            // the same family and text. No table row is re-encoded here:
            // adding a provider-agnostic row must not break the property.
            let upper = model_id.to_ascii_uppercase();
            prop_assert_eq!(
                family_for(&model_id),
                family_for(&upper),
                "family selection must be ASCII case-insensitive for {model_id:?}"
            );
            prop_assert_eq!(
                builtin_guidance(&model_id),
                builtin_guidance(&upper),
                "layer text must be ASCII case-insensitive for {model_id:?}"
            );
            // Family and text agree: a matched family has guidance, an
            // unknown model has none.
            prop_assert_eq!(
                family_for(&model_id).is_some(),
                !builtin_guidance(&model_id).is_empty()
            );
            let override_arg = has_override.then_some(override_text.as_str());
            let got = guidance(&model_id, &alias, override_arg);
            let overridden = override_arg.is_some_and(|text| !text.trim().is_empty());
            match override_arg {
                Some(text) if overridden => {
                    prop_assert_eq!(got.as_str(), text, "override must win verbatim")
                }
                _ => {
                    let builtin = builtin_guidance(&model_id);
                    if !builtin.is_empty() {
                        prop_assert_eq!(got.as_str(), builtin);
                    } else {
                        prop_assert_eq!(got.as_str(), builtin_guidance(&alias));
                    }
                    // The guidance equals one of the built-in texts (asserted
                    // above), never the raw table wording: nothing to add.
                }
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn job_metadata_stays_bounded_redacted_and_owner_scoped() {
    use hans::jobs::JobRegistry;
    property(
        (
            gens::string().max_len(400),
            gens::string().max_len(400),
            gens::string().max_len(400),
            gens::bool(),
        ),
        |cx, (file_name, code, message, fail)| {
            cx.collect("job-metadata");
            let registry = JobRegistry::new();
            let id = registry.begin("alice", "turn", Some("ses_1"), "general");
            for _ in 0..20 {
                registry.add_result_file(&id, &file_name);
            }
            registry.add_result_file_for_session("alice", "ses_1", &file_name);
            registry.add_result_file_for_session("bob", "ses_1", &file_name);
            for _ in 0..12 {
                if fail {
                    registry.fail(&id, &code, &message);
                } else {
                    registry.finish(&id, "finished");
                }
            }
            let jobs = registry.list("alice", 10);
            prop_assert_eq!(jobs.len(), 1);
            prop_assert!(registry.list("bob", 10).is_empty(), "foreign job leaked");
            let job = &jobs[0];
            prop_assert!(job.result_files.len() <= 16);
            prop_assert!(job.timeline.len() <= 8 && !job.timeline.is_empty());
            for name in &job.result_files {
                prop_assert!(!name.contains('/') && !name.contains('\\'));
                prop_assert!(name.chars().all(|c| !c.is_control()));
                prop_assert!(name.chars().count() <= 128);
            }
            if fail {
                let error = job.error.as_ref().expect("failed job has error");
                prop_assert!(error.code.chars().count() <= 40);
                prop_assert!(error
                    .code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')));
                prop_assert!(error.message.chars().count() <= 200);
                prop_assert!(!error.message.contains('\n'));
                prop_assert!(!error.message.contains("http://"));
                prop_assert!(!error.message.contains("https://"));
                let value = job.to_value();
                prop_assert!(value["error"]["message"].is_string());
            } else {
                prop_assert!(job.error.is_none());
            }
            prop_assert_eq!(job.status, if fail { "failed" } else { "finished" });
        },
    )
    .check();
}
