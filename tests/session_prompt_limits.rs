//! #108/#113/#129: cap, surrogate, rate-limit and fork-limit edge cases for
//! session writes, split out of `tests/session_prompt.rs` (size follow-up).

use hans::db::NewMessage;
use serde_json::json;

#[path = "support/session_prompt_fixture.rs"]
mod fixture;
use fixture::{basic, create, exchange, patch, request, retry_after, start};

#[test]
fn cap_counts_utf8_bytes_not_chars_at_http_and_store() {
    let server = start("multibyte");
    let alice = basic("alice", "alice-password");
    let max = hans::session_prompt::MAX_BYTES;
    // Two-byte chars: the exact byte cap is well below the char cap, one more
    // char is only two bytes over.
    let exact = "ä".repeat(max / 2);
    let over = "ä".repeat(max / 2 + 1);
    assert_eq!(exact.len(), max);
    assert!(over.len() > max && over.chars().count() < max);

    let (status, body) = create(&server, &alice, json!({"title": "m", "systemPrompt": over}));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("exceeds"),
        "{body}"
    );

    let (status, body) = create(
        &server,
        &alice,
        json!({"title": "m", "systemPrompt": exact}),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["systemPrompt"].as_str().unwrap().len(), max);
    let id = body["id"].as_str().unwrap().to_string();

    let (status, body) = patch(&server, &alice, &id, json!({"systemPrompt": over}));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("exceeds"),
        "{body}"
    );

    // The store re-checks the same byte cap: direct callers cannot bypass it.
    let store = &server.app.store;
    for error in [
        store
            .set_session_system_prompt(&id, "alice", Some(&over))
            .unwrap_err(),
        store
            .create_agent_session_full("alice", "m", "general", None, None, None, Some(&over))
            .unwrap_err(),
        store
            .patch_session(
                &id,
                "alice",
                hans::session_store::SessionPatch {
                    system_prompt: Some(Some(&over)),
                    ..Default::default()
                },
            )
            .unwrap_err(),
    ] {
        assert!(error.contains("exceeds"), "{error}");
    }
    assert!(store
        .set_session_system_prompt(&id, "alice", Some(&exact))
        .unwrap());
}

#[test]
fn lone_surrogates_are_rejected_by_the_json_parser() {
    let server = start("surrogate");
    let alice = basic("alice", "alice-password");
    let (_, body) = create(&server, &alice, json!({"title": "s"}));
    let id = body["id"].as_str().unwrap().to_string();
    // Raw JSON text: a lone UTF-16 surrogate escape is not a valid Rust
    // string, so serde_json rejects it with a generic 400 before
    // `session_prompt::validate` (which never sees a lone surrogate) runs.
    for (method, path, raw) in [
        (
            "POST",
            "/api/sessions".to_string(),
            r#"{"title":"s","systemPrompt":"\ud800"}"#,
        ),
        (
            "POST",
            "/api/sessions".to_string(),
            r#"{"title":"s","systemPrompt":"\udc00"}"#,
        ),
        (
            "PATCH",
            format!("/api/sessions/{id}"),
            r#"{"systemPrompt":"\ud800"}"#,
        ),
    ] {
        let (status, body) = request(server.port, method, &path, &alice, Some(raw));
        assert_eq!(status, 400, "{method} {raw} -> {body}");
        assert_eq!(body["_tag"], "BadRequest", "{method} {raw} -> {body}");
        assert_eq!(
            body["message"],
            json!("invalid JSON body"),
            "{method} {raw} -> {body}"
        );
    }
    let (_, body) = request(
        server.port,
        "GET",
        &format!("/api/sessions/{id}"),
        &alice,
        None,
    );
    assert!(body.get("systemPrompt").is_none(), "{body}");
}

#[test]
fn session_writes_are_rate_limited_per_user_with_retry_after() {
    let server = start("session-limit");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let (_, body) = create(&server, &alice, json!({"title": "limit"}));
    let id = body["id"].as_str().unwrap().to_string();
    let (status, body) = patch(&server, &alice, &id, json!({"title": "one"}));
    assert_eq!(status, 200, "{body}");

    // Drain at one fixed far-future timestamp: the route's own clock is
    // always behind it, so no token can refill no matter how long the test
    // takes (no sleep, no wall-clock window).
    const ANCHOR: u64 = u64::MAX / 2;
    let drain = |key: &str, limit: u32| {
        for _ in 0..limit {
            assert!(server.app.limiter.check(key, limit, 60_000, ANCHOR).is_ok());
        }
    };
    // The limiter's retry hint for an empty bucket, in whole seconds as the
    // `429` header reports it.
    let retry_seconds = |limit: u32| (60_000u64.div_ceil(u64::from(limit))).div_ceil(1000).max(1);
    let rate_limited_audits = |action: &str| {
        server
            .app
            .store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|entry| entry.action == action && entry.detail == "rate-limited")
            .count()
    };

    for _ in 0..2 {
        // Re-drain before each request: the route resets last_ms to the real
        // clock on every check, so only a fresh anchor keeps the exact
        // Retry-After assertion independent of elapsed wall time.
        drain("session_patch:alice", hans::session_http::PATCH_PER_MINUTE);
        let (status, headers, body) = exchange(
            server.port,
            "PATCH",
            &format!("/api/sessions/{id}"),
            &alice,
            Some(&json!({"title": "over"}).to_string()),
        );
        assert_eq!(status, 429, "{body}");
        assert_eq!(body["_tag"], "RateLimited");
        // Exact value: `contains("retry-after: 2")` would also match `20`.
        assert_eq!(
            retry_after(&headers),
            Some(retry_seconds(hans::session_http::PATCH_PER_MINUTE)),
            "{headers}"
        );
    }
    // The audit write is bounded too: two rejected PATCHes share one row.
    assert_eq!(rate_limited_audits("session.update"), 1);

    for _ in 0..2 {
        drain(
            "session_create:alice",
            hans::session_http::CREATE_PER_MINUTE,
        );
        let (status, headers, body) =
            exchange(server.port, "POST", "/api/sessions", &alice, Some("{}"));
        assert_eq!(status, 429, "{body}");
        assert_eq!(body["_tag"], "RateLimited");
        assert_eq!(
            retry_after(&headers),
            Some(retry_seconds(hans::session_http::CREATE_PER_MINUTE)),
            "{headers}"
        );
    }
    assert_eq!(rate_limited_audits("session.create"), 1);

    // Per-user buckets: another user is unaffected.
    let (_, body) = create(&server, &bob, json!({"title": "bob"}));
    let bob_id = body["id"].as_str().unwrap().to_string();
    let (status, body) = patch(&server, &bob, &bob_id, json!({"title": "bob2"}));
    assert_eq!(status, 200, "{body}");
}

#[test]
fn fork_is_rate_limited_per_user_with_retry_after_and_bounded_audit() {
    let server = start("fork-limit");
    let alice = basic("alice", "alice-password");
    let (_, body) = create(&server, &alice, json!({"title": "fork"}));
    let id = body["id"].as_str().unwrap().to_string();
    let boundary = server
        .app
        .store
        .add_message(
            &id,
            "alice",
            NewMessage {
                role: "user",
                content: "hi",
                ..Default::default()
            },
        )
        .unwrap()
        .id;

    // Same fixed-anchor drain as the create/PATCH test above.
    const ANCHOR: u64 = u64::MAX / 2;
    let limit = hans::session_http::FORK_PER_MINUTE;
    let retry_seconds = (60_000u64.div_ceil(u64::from(limit))).div_ceil(1000).max(1);
    for _ in 0..2 {
        for _ in 0..limit {
            assert!(server
                .app
                .limiter
                .check("session_fork:alice", limit, 60_000, ANCHOR)
                .is_ok());
        }
        let (status, headers, body) = exchange(
            server.port,
            "POST",
            &format!("/api/sessions/{id}/fork"),
            &alice,
            Some(&json!({"beforeMessageId": boundary}).to_string()),
        );
        assert_eq!(status, 429, "{body}");
        assert_eq!(body["_tag"], "RateLimited");
        assert_eq!(retry_after(&headers), Some(retry_seconds), "{headers}");
    }
    // Two rejected forks share one audit row (per user and action).
    let audits = server
        .app
        .store
        .list_audit(100)
        .unwrap()
        .iter()
        .filter(|entry| entry.action == "session.fork" && entry.detail == "rate-limited")
        .count();
    assert_eq!(audits, 1);
}
