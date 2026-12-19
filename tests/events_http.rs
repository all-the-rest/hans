//! #109/#114: the owner-scoped event bus over HTTP - one bus and ring per
//! owner, fanned out to several independent SSE connections, with replay,
//! resync, subscription caps and rate limits exercised end to end.

#[path = "support/http_fixture.rs"]
mod http_fixture;

use http_fixture::{
    basic, create_session, events_response, login, probe, retry_after, start, status_body, Sse,
};
use serde_json::json;

/// The bus keeps the last 2048 envelopes per owner (`docs/events.md`); one
/// more evicts seq 1 so `since=0` can no longer be replayed.
const RING_EVENTS: usize = 2049;

#[test]
fn two_connections_of_one_owner_receive_every_event_independently() {
    let server = start("two-connections");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut first = Sse::open(server.port, &auth, None);
    let mut second = Sse::open(server.port, &auth, None);
    let first_id = create_session(server.port, &auth, "one");
    // Both open connections of the same user see the same event, and its
    // payload is exactly the ids/status contract - never the session title.
    for sse in [&mut first, &mut second] {
        let event = sse.next_event();
        assert_eq!(event["type"], "session.created", "{event}");
        assert_eq!(
            event["data"],
            json!({"sessionId": first_id, "agent": "general"}),
            "{event}"
        );
    }
    // Closing one connection never affects the other.
    drop(first);
    let second_id = create_session(server.port, &auth, "two");
    let event = second.next_event();
    assert_eq!(event["type"], "session.created", "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": second_id, "agent": "general"}),
        "{event}"
    );
    drop(second);
    server.stop();
}

#[test]
fn event_streams_are_owner_scoped_and_need_authentication() {
    let server = start("owner-scope");
    let alice_cookie = login(server.port, "alice", "alice-password");
    let bob_cookie = login(server.port, "bob", "bob-password");
    let alice_auth = [("Cookie", alice_cookie.as_str())];
    let bob_auth = [("Cookie", bob_cookie.as_str())];
    let mut alice_stream = Sse::open(server.port, &alice_auth, None);
    let mut bob_stream = Sse::open(server.port, &bob_auth, None);
    let alice_id = create_session(server.port, &alice_auth, "alice-only");
    let event = alice_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_id, "agent": "general"}),
        "{event}"
    );
    let bob_id = create_session(server.port, &bob_auth, "bob-only");
    let event = bob_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_id, "agent": "general"}),
        "{event}"
    );
    // The other direction: bob's event never reaches alice's stream.
    alice_stream.assert_no_event("bob's event must not reach alice");
    // ... and alice's stream is still healthy afterwards.
    let third_id = create_session(server.port, &alice_auth, "alice-again");
    let event = alice_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": third_id, "agent": "general"}),
        "{event}"
    );
    // No credentials, a wrong password and a malformed Basic header all get
    // the full 401 status line, never an SSE frame - and the exact same body,
    // so the rejection reveals nothing about which part was wrong.
    let wrong = basic("alice", "wrong-password");
    let responses = [
        events_response(server.port, &[]),
        events_response(server.port, &[("Authorization", wrong.as_str())]),
        events_response(server.port, &[("Authorization", "Basic not-base64!")]),
    ];
    let expected = status_body(&responses[0]);
    for response in &responses {
        assert!(
            response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "{response}"
        );
        assert!(response.contains("www-authenticate: Basic"), "{response}");
        assert!(!response.contains("data:"), "{response}");
        assert_eq!(
            status_body(response),
            expected,
            "401 bodies differ: {response}"
        );
    }
    drop(alice_stream);
    drop(bob_stream);
    server.stop();
}

#[test]
fn since_and_last_event_id_replay_missed_events_from_the_owner_ring() {
    let server = start("replay");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut live = Sse::open(server.port, &auth, None);
    let first_id = create_session(server.port, &auth, "first");
    let first = live.next_event();
    assert_eq!(
        first["data"],
        json!({"sessionId": first_id, "agent": "general"}),
        "{first}"
    );
    let seq = first["seq"].as_u64().expect("seq");
    let second_id = create_session(server.port, &auth, "second");
    // Collect every live frame for the second create instead of assuming
    // exactly one event per request.
    let mut live_seqs = Vec::new();
    loop {
        let event = live.next_event();
        live_seqs.push(event["seq"].as_u64().expect("seq"));
        if event["data"] == json!({"sessionId": second_id, "agent": "general"}) {
            break;
        }
    }
    assert!(!live_seqs.is_empty());
    // A late connection with `since` replays everything after that seq...
    let mut late = Sse::open(server.port, &auth, Some(seq));
    for expected in &live_seqs {
        let replayed = late.next_event();
        assert_eq!(replayed["seq"].as_u64(), Some(*expected), "{replayed}");
    }
    // ... and the `Last-Event-ID` header is the same cursor.
    let seq_text = seq.to_string();
    let mut by_header = Sse::open(
        server.port,
        &[
            ("Cookie", cookie.as_str()),
            ("Last-Event-ID", seq_text.as_str()),
        ],
        None,
    );
    let replayed = by_header.next_event();
    assert_eq!(replayed["seq"].as_u64(), Some(live_seqs[0]), "{replayed}");
    drop(live);
    drop(late);
    drop(by_header);
    server.stop();
}

#[test]
fn replay_uses_the_requesting_owners_ring_only() {
    let server = start("cross-owner-replay");
    let alice_cookie = login(server.port, "alice", "alice-password");
    let bob_cookie = login(server.port, "bob", "bob-password");
    let alice_auth = [("Cookie", alice_cookie.as_str())];
    let bob_auth = [("Cookie", bob_cookie.as_str())];
    let mut alice_live = Sse::open(server.port, &alice_auth, None);
    let mut bob_live = Sse::open(server.port, &bob_auth, None);
    let next_seq = |sse: &mut Sse| sse.next_event()["seq"].as_u64().expect("seq");
    let alice_first = create_session(server.port, &alice_auth, "alice-1");
    let alice_first_seq = next_seq(&mut alice_live);
    let alice_second = create_session(server.port, &alice_auth, "alice-2");
    let alice_second_seq = next_seq(&mut alice_live);
    let bob_first = create_session(server.port, &bob_auth, "bob-1");
    next_seq(&mut bob_live);
    let bob_second = create_session(server.port, &bob_auth, "bob-2");
    let bob_second_seq = next_seq(&mut bob_live);
    let bob_third = create_session(server.port, &bob_auth, "bob-3");
    let bob_third_seq = next_seq(&mut bob_live);
    // Bob reconnects with his own second seq: per-owner sequences mean he only
    // replays his own ring - his third event, never alice's.
    let mut bob_stream = Sse::open(server.port, &bob_auth, Some(bob_second_seq));
    let event = bob_stream.next_event();
    assert_eq!(event["seq"].as_u64(), Some(bob_third_seq), "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_third, "agent": "general"}),
        "{event}"
    );
    for alice_id in [&alice_first, &alice_second] {
        assert!(!event.to_string().contains(alice_id), "{event}");
    }
    // Alice's ring maps the same seqs to her own events, not bob's.
    let mut alice_stream = Sse::open(server.port, &alice_auth, Some(alice_first_seq));
    let event = alice_stream.next_event();
    assert_eq!(event["seq"].as_u64(), Some(alice_second_seq), "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_second, "agent": "general"}),
        "{event}"
    );
    for bob_id in [&bob_first, &bob_second, &bob_third] {
        assert!(!event.to_string().contains(bob_id), "{event}");
    }
    // A foreign cursor above bob's last seq (alice keeps publishing until she
    // passes it) is treated as a restart: bob resyncs instead of splicing
    // alice's higher epoch into his ring.
    let mut alice_high = alice_second_seq;
    while alice_high <= bob_third_seq {
        create_session(server.port, &alice_auth, "alice-more");
        alice_high = next_seq(&mut alice_live);
    }
    let mut bob_restarted = Sse::open(server.port, &bob_auth, Some(alice_high));
    let event = bob_restarted.next_event();
    assert_eq!(event["type"], "resync_required", "{event}");
    drop(bob_stream);
    drop(alice_stream);
    drop(alice_live);
    drop(bob_live);
    drop(bob_restarted);
    server.stop();
}

#[test]
fn ring_gap_over_http_requests_a_resync() {
    let server = start("ring-gap");
    let alice_cookie = login(server.port, "alice", "alice-password");
    let bob_cookie = login(server.port, "bob", "bob-password");
    let bob_auth = [("Cookie", bob_cookie.as_str())];
    let bob_id = create_session(server.port, &bob_auth, "bob-kept");
    let alice_auth = [("Cookie", alice_cookie.as_str())];
    // HTTP session creates are capped at 30/min per user (#113), so fill
    // alice's ring on the shared bus directly: exactly RING_EVENTS = 2049
    // envelopes - one more than the 2048-entry ring, so seq 1 is evicted.
    for _ in 0..RING_EVENTS {
        server.events.publish("alice", "session.updated", json!({}));
    }
    // Alice's cursor 0 is now below her retained ring: resync.
    let mut late = Sse::open(server.port, &alice_auth, Some(0));
    let event = late.next_event();
    assert_eq!(event["type"], "resync_required", "{event}");
    assert_eq!(event["data"], json!({}), "{event}");
    // Bob's ring was never touched by alice's flood: his cursor 0 still replays.
    let mut bob_stream = Sse::open(server.port, &bob_auth, Some(0));
    let event = bob_stream.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_id, "agent": "general"}),
        "{event}"
    );
    // Alice's bus is still healthy for live delivery after the resync.
    let mut live = Sse::open(server.port, &alice_auth, None);
    let fresh_id = create_session(server.port, &alice_auth, "after-gap");
    let event = live.next_event();
    assert_eq!(
        event["data"],
        json!({"sessionId": fresh_id, "agent": "general"}),
        "{event}"
    );
    drop(late);
    drop(bob_stream);
    drop(live);
    server.stop();
}

#[test]
fn ninth_concurrent_connection_is_rejected_with_retry_after() {
    let server = start("sub-cap");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(Sse::open(server.port, &auth, None));
    }
    let response = events_response(server.port, &auth);
    assert!(
        response.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
        "{response}"
    );
    // The subscription cap always asks for a full minute.
    assert_eq!(retry_after(&response), 60, "{response}");
    drop(held);
    server.stop();
}

#[test]
fn event_connections_are_rate_limited_per_minute() {
    let server = start("rate-limit");
    let cookie = login(server.port, "alice", "alice-password");
    let auth = [("Cookie", cookie.as_str())];
    // The 30/min limiter is a token bucket checked before the subscription
    // cap: hold the 8 subscriptions, then spend the remaining 22 tokens on
    // probes that are answered by the cap (Retry-After 60), and the 31st
    // connection is the first one the limiter itself rejects (it refills a
    // token every 2 s, so its hint is below a minute).
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(Sse::open(server.port, &auth, None));
    }
    for probe_index in 0..22 {
        let head = probe(server.port, &auth);
        assert!(
            head.starts_with("HTTP/1.1 429"),
            "probe {probe_index}: {head}"
        );
        assert_eq!(retry_after(&head), 60, "probe {probe_index}: {head}");
    }
    let head = probe(server.port, &auth);
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    assert!(
        retry_after(&head) < 60,
        "the 30/min limiter must reject the 31st connection: {head}"
    );
    drop(held);
    server.stop();
}
