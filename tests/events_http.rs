//! #109/#114: the owner-scoped event bus over HTTP - one bus and ring per
//! owner, fanned out to several independent SSE connections, with replay,
//! resync, subscription caps and rate limits exercised end to end.

#[path = "support/http_fixture.rs"]
mod http_fixture;

use hans::events::{MAX_SUBS_PER_OWNER, RING_CAP};
use hans::events_http::{EVENTS_PER_MINUTE, EVENTS_WINDOW_MS};
use http_fixture::{
    basic, create_session, events_response, login, probe, retry_after, start, status_body, Sse,
};
use serde_json::json;

/// The bus keeps the last [`RING_CAP`] envelopes per owner (`docs/events.md`);
/// one more evicts seq 1 so `since=0` can no longer be replayed.
const RING_EVENTS: usize = RING_CAP + 1;

/// One token of the events limiter refills per this interval.
const REFILL: std::time::Duration =
    std::time::Duration::from_millis(EVENTS_WINDOW_MS / EVENTS_PER_MINUTE as u64);

/// Reads live frames until the create event for `session_id` arrives. A
/// create may publish more than one bus event, so callers never assume
/// exactly one frame per request. Every skipped frame is checked against
/// `foreign`: an event for another owner's session must never reach this
/// stream, so it is a failure, not something to silently consume.
fn created_event(sse: &mut Sse, session_id: &str, foreign: &[&str]) -> serde_json::Value {
    loop {
        let event = sse.next_event();
        for id in foreign {
            assert!(
                !event.to_string().contains(id),
                "foreign event on this stream: {event}"
            );
        }
        if event["data"]["sessionId"] == session_id {
            sse.assert_no_foreign_event(foreign, "after the target event");
            return event;
        }
    }
}

/// [`created_event`], reduced to the event's seq.
fn created_seq(sse: &mut Sse, session_id: &str) -> u64 {
    created_event(sse, session_id, &[])["seq"]
        .as_u64()
        .expect("seq")
}

/// Reads replayed frames until the create event for `session_id` arrives,
/// asserting every frame names no `foreign` session id - before the target
/// and in a trailing quiet window after it. Like [`created_event`] it never
/// assumes a request published exactly one frame.
fn replay_until(sse: &mut Sse, session_id: &str, foreign: &[&str]) -> serde_json::Value {
    loop {
        let event = sse.next_event();
        for id in foreign {
            assert!(!event.to_string().contains(id), "{event}");
        }
        if event["data"]["sessionId"] == session_id {
            sse.assert_no_foreign_event(foreign, "after the replayed target");
            return event;
        }
    }
}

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
        let event = created_event(sse, &first_id, &[]);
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
    let event = created_event(&mut second, &second_id, &[]);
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
    let event = created_event(&mut alice_stream, &alice_id, &[]);
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_id, "agent": "general"}),
        "{event}"
    );
    let bob_id = create_session(server.port, &bob_auth, "bob-only");
    let event = created_event(&mut bob_stream, &bob_id, &[alice_id.as_str()]);
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_id, "agent": "general"}),
        "{event}"
    );
    // The other direction: bob's event never reaches alice's stream (alice's
    // own frames stay tolerated).
    alice_stream.assert_no_foreign_event(&[&bob_id], "bob's event must not reach alice");
    // ... and alice's stream is still healthy afterwards.
    let third_id = create_session(server.port, &alice_auth, "alice-again");
    let event = created_event(&mut alice_stream, &third_id, &[bob_id.as_str()]);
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
    let first = created_event(&mut live, &first_id, &[]);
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
    let alice_first = create_session(server.port, &alice_auth, "alice-1");
    let alice_first_seq = created_seq(&mut alice_live, &alice_first);
    let alice_second = create_session(server.port, &alice_auth, "alice-2");
    let alice_second_seq = created_seq(&mut alice_live, &alice_second);
    let bob_first = create_session(server.port, &bob_auth, "bob-1");
    created_seq(&mut bob_live, &bob_first);
    let bob_second = create_session(server.port, &bob_auth, "bob-2");
    let bob_second_seq = created_seq(&mut bob_live, &bob_second);
    let bob_third = create_session(server.port, &bob_auth, "bob-3");
    let bob_third_seq = created_seq(&mut bob_live, &bob_third);
    // Bob reconnects with his own second seq: per-owner sequences mean he only
    // replays his own ring - his third event, never alice's.
    let mut bob_stream = Sse::open(server.port, &bob_auth, Some(bob_second_seq));
    let event = replay_until(&mut bob_stream, &bob_third, &[&alice_first, &alice_second]);
    assert_eq!(event["seq"].as_u64(), Some(bob_third_seq), "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_third, "agent": "general"}),
        "{event}"
    );
    // Alice's ring maps the same seqs to her own events, not bob's.
    let mut alice_stream = Sse::open(server.port, &alice_auth, Some(alice_first_seq));
    let event = replay_until(
        &mut alice_stream,
        &alice_second,
        &[&bob_first, &bob_second, &bob_third],
    );
    assert_eq!(event["seq"].as_u64(), Some(alice_second_seq), "{event}");
    assert_eq!(
        event["data"],
        json!({"sessionId": alice_second, "agent": "general"}),
        "{event}"
    );
    // A foreign cursor above bob's last seq (alice keeps publishing until she
    // passes it) is treated as a restart: bob resyncs instead of splicing
    // alice's higher epoch into his ring.
    let mut alice_high = alice_second_seq;
    while alice_high <= bob_third_seq {
        let more = create_session(server.port, &alice_auth, "alice-more");
        alice_high = created_seq(&mut alice_live, &more);
    }
    let mut bob_restarted = Sse::open(server.port, &bob_auth, Some(alice_high));
    let event = bob_restarted.next_event();
    assert_eq!(event["type"], "resync_required", "{event}");
    // Publish one more alice event after the resync, so the no-event check
    // below is not trivially satisfied: it must not reach bob's stream
    // (owner routing already makes that impossible).
    create_session(server.port, &alice_auth, "alice-after-resync");
    bob_restarted.assert_no_event("a foreign frame followed the resync");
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
    // HTTP session creates are capped at
    // `hans::session_http::CREATE_PER_MINUTE` per user (#113), so fill alice's
    // ring on the shared bus directly: exactly RING_EVENTS envelopes - one
    // more than the RING_CAP-entry ring, so seq 1 is evicted.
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
    let event = created_event(&mut bob_stream, &bob_id, &[]);
    assert_eq!(
        event["data"],
        json!({"sessionId": bob_id, "agent": "general"}),
        "{event}"
    );
    // Alice's bus is still healthy for live delivery after the resync.
    let mut live = Sse::open(server.port, &alice_auth, None);
    let fresh_id = create_session(server.port, &alice_auth, "after-gap");
    let event = created_event(&mut live, &fresh_id, &[bob_id.as_str()]);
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
    for _ in 0..MAX_SUBS_PER_OWNER {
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
    // The EVENTS_PER_MINUTE limiter is a token bucket checked before the
    // subscription cap: hold every subscription, then probe. A probe the
    // limiter admits is answered by the cap (Retry-After 60); the first probe
    // it rejects carries the sub-minute refill hint instead.
    let mut held = Vec::new();
    for _ in 0..MAX_SUBS_PER_OWNER {
        held.push(Sse::open(server.port, &auth, None));
    }
    // A loaded runner may refill a token mid-loop (one per REFILL), shifting
    // which probe the limiter rejects: never pin the exact 31st, keep probing
    // until the limiter itself rejects instead of the cap. The cap rejections
    // before that still pin the bucket capacity: the bucket starts full
    // (EVENTS_PER_MINUTE), the held subscriptions consumed MAX_SUBS_PER_OWNER
    // tokens and every admitted probe one more, so at least
    // EVENTS_PER_MINUTE - MAX_SUBS_PER_OWNER probes get the cap's minute hint
    // (a refill can only add more).
    let max_limiter_hint = REFILL.as_millis().div_ceil(1000) as u64;
    let mut cap_rejections = 0usize;
    let mut rejected_by_limiter = false;
    for probe_index in 0..(2 * EVENTS_PER_MINUTE) {
        let head = probe(server.port, &auth);
        assert!(
            head.starts_with("HTTP/1.1 429"),
            "probe {probe_index}: {head}"
        );
        let retry = retry_after(&head);
        if retry < 60 {
            // The limiter's hint is at most one refill (rounded up to whole
            // seconds like `send_rate_limited`), never a minute.
            assert!(
                retry <= max_limiter_hint.max(1),
                "probe {probe_index}: {head}"
            );
            rejected_by_limiter = true;
            break;
        }
        assert_eq!(retry, 60, "probe {probe_index}: {head}");
        cap_rejections += 1;
    }
    assert!(
        cap_rejections >= EVENTS_PER_MINUTE as usize - MAX_SUBS_PER_OWNER,
        "only {cap_rejections} cap rejections before the limiter fired"
    );
    assert!(
        rejected_by_limiter,
        "the {EVENTS_PER_MINUTE}/min limiter never rejected a probe"
    );
    drop(held);
    server.stop();
}
