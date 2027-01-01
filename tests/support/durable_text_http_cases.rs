//! Ordinary synthetic HTTP acceptance and disconnect behavior (#223).
use super::*;
use std::net::Shutdown;

fn create(f: &HttpFixture, auth: &str) -> String {
    let (status, body) = rj(f, "POST", "/api/sessions", auth, "{\"title\":\"durable\"}");
    assert_eq!(status, 201);
    body["id"].as_str().unwrap().to_string()
}

fn operation(nonce: &str) -> String {
    format!("run-{}-{nonce}", now_ms().max(0))
}

fn payload(id: &str, text: &str) -> String {
    json!({"delivery":"durable","operationId":id,"content":text}).to_string()
}

fn wait_idle(f: &HttpFixture, id: &str) {
    for _ in 0..750 {
        if !f.agent.is_busy(id) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("durable turn did not finish");
}

#[test]
fn durable_ack_closes_before_turn_and_same_operation_does_not_run_twice() {
    // Existing deterministic fake model + the same harmless local delay
    // fixture already used for the ordinary busy queue tests.
    let f = http_fixture(json!([
        {"tool":"shell","args":{"command":"sleep 10"}},
        {"content":"durable answer"}
    ]));
    let auth = basic("alice");
    assert_eq!(
        rj(&f, "GET", "/api/health", &auth, "").1["durableTextSubmission"],
        true
    );
    let session = create(&f, &auth);
    let path = format!("/api/sessions/{session}/messages");
    let id = operation("durable-one");
    let body = payload(&id, "durable text");

    let (status, receipt) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 202, "{receipt}");
    assert_eq!(receipt["status"], "started-or-unknown");
    assert_eq!(receipt["operationId"], id);
    assert!(receipt["messageId"].as_i64().is_some());
    // request() read to EOF and dropped the client socket. The explicit
    // accepted turn must still be running, not cancelled by that closure.
    assert!(f.agent.is_busy(&session));
    let (status, repeated) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 202, "{repeated}");
    assert_eq!(repeated, receipt);
    let (status, busy) = rj(
        &f,
        "POST",
        &path,
        &auth,
        &payload(&operation("waiting"), "not accepted yet"),
    );
    assert_eq!(status, 409);
    assert_eq!(busy["_tag"], "SessionBusy");
    assert!(!contents(&f, &session, &auth)
        .iter()
        .any(|text| text == "not accepted yet"));

    wait_idle(&f, &session);
    let (status, terminal) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 200, "{terminal}");
    assert_eq!(terminal["status"], "completed");
    assert_eq!(terminal["id"], receipt["id"]);
    assert_eq!(terminal["messageId"], receipt["messageId"]);
    let texts = contents(&f, &session, &auth);
    assert_eq!(
        texts.iter().filter(|text| *text == "durable text").count(),
        1
    );
    assert_eq!(
        texts
            .iter()
            .filter(|text| *text == "durable answer")
            .count(),
        1
    );

    // Pausing affects new dispatch, not a prior read-only receipt.
    assert_eq!(
        rj(
            &f,
            "POST",
            &format!("/api/sessions/{session}/pause"),
            &auth,
            "{}"
        )
        .0,
        200
    );
    assert_eq!(rj(&f, "POST", &path, &auth, &body), (200, terminal));
    assert_eq!(
        rj(
            &f,
            "POST",
            &path,
            &auth,
            &payload(&operation("paused"), "new text")
        )
        .0,
        409
    );
}

#[test]
fn lost_ack_is_reconciled_without_another_turn() {
    let f = http_fixture(json!([{"content":"one answer"}]));
    let auth = basic("alice");
    let session = create(&f, &auth);
    let path = format!("/api/sessions/{session}/messages");
    let body = payload(&operation("lost-ack"), "lost acknowledgement");
    let mut socket = TcpStream::connect(("127.0.0.1", f.port)).unwrap();
    let raw = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    socket.write_all(raw.as_bytes()).unwrap();
    let _ = socket.shutdown(Shutdown::Write);
    drop(socket);
    // Observe the original submission persist and finish before retrying,
    // so the test cannot pass merely because a new attempt started a turn.
    for _ in 0..500 {
        if contents(&f, &session, &auth)
            .iter()
            .any(|text| text == "one answer")
            && !f.agent.is_busy(&session)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(contents(&f, &session, &auth)
        .iter()
        .any(|text| text == "one answer"));
    wait_idle(&f, &session);
    let (status, receipt) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 200, "{receipt}");
    assert_eq!(receipt["status"], "completed");
    let texts = contents(&f, &session, &auth);
    assert_eq!(
        texts
            .iter()
            .filter(|text| *text == "lost acknowledgement")
            .count(),
        1
    );
    assert_eq!(texts.iter().filter(|text| *text == "one answer").count(), 1);
}

#[test]
fn explicit_interrupt_and_invalid_new_requests_keep_terminal_receipt() {
    let f = http_fixture(json!([{"tool":"shell","args":{"command":"sleep 10"}}]));
    let auth = basic("alice");
    let session = create(&f, &auth);
    let path = format!("/api/sessions/{session}/messages");
    let id = operation("interrupt");
    let body = payload(&id, "interrupt this");
    let (status, started) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 202);
    assert_eq!(
        rj(
            &f,
            "POST",
            &format!("/api/sessions/{session}/interrupt"),
            &auth,
            ""
        )
        .0,
        200
    );
    wait_idle(&f, &session);
    let (status, terminal) = rj(&f, "POST", &path, &auth, &body);
    assert_eq!(status, 200, "{terminal}");
    assert_eq!(terminal["status"], "interrupted");
    assert_eq!(terminal["id"], started["id"]);
    let (status, conflict) = rj(&f, "POST", &path, &auth, &payload(&id, "different text"));
    assert_eq!(
        (status, conflict["_tag"].as_str()),
        (409, Some("ReceiptConflict"))
    );
    let expired = format!("run-{}-old", now_ms() - 13 * 60 * 60 * 1000);
    let (status, expired) = rj(&f, "POST", &path, &auth, &payload(&expired, "expired text"));
    assert_eq!(
        (status, expired["_tag"].as_str()),
        (409, Some("ReceiptExpired"))
    );
    let unavailable = json!({"delivery":"durable","operationId":operation("unknown-model"),"content":"unavailable","model":"not-a-model"});
    assert_eq!(
        rj(&f, "POST", &path, &auth, &unavailable.to_string()).0,
        400
    );
    let combined = json!({"delivery":"durable","operationId":operation("combined"),"content":"combined","queue":true});
    assert_eq!(rj(&f, "POST", &path, &auth, &combined.to_string()).0, 400);
    let actions = json!({"delivery":"durable","operationId":operation("actions"),"content":"actions","explicitActions":["marker"]});
    assert_eq!(rj(&f, "POST", &path, &auth, &actions.to_string()).0, 400);
    for delivery in [json!("other"), json!(null), json!(true)] {
        let unsupported = json!({"delivery":delivery,"content":"unsupported"});
        let (status, error) = rj(&f, "POST", &path, &auth, &unsupported.to_string());
        assert_eq!((status, error["_tag"].as_str()), (400, Some("BadRequest")));
    }
    let texts = contents(&f, &session, &auth);
    assert_eq!(
        texts
            .iter()
            .filter(|text| *text == "interrupt this")
            .count(),
        1
    );
    assert!(!texts.iter().any(|text| matches!(
        text.as_str(),
        "different text" | "expired text" | "unavailable" | "combined" | "actions" | "unsupported"
    )));
}

#[test]
fn durable_and_ordinary_messages_share_rate_limit() {
    let f = http_fixture_with_limit(json!([{"content":"one reply"}]), 1);
    let auth = basic("alice");
    let session = create(&f, &auth);
    let path = format!("/api/sessions/{session}/messages");
    let body = payload(&operation("rate"), "one allowed");
    assert_eq!(rj(&f, "POST", &path, &auth, &body).0, 202);
    let (status, denied) = rj(
        &f,
        "POST",
        &path,
        &auth,
        "{\"content\":\"ordinary denied\"}",
    );
    assert_eq!(
        (status, denied["_tag"].as_str()),
        (429, Some("RateLimited"))
    );
    assert_eq!(rj(&f, "POST", &path, &auth, &body).0, 429);
    wait_idle(&f, &session);
    let texts = contents(&f, &session, &auth);
    assert_eq!(
        texts.iter().filter(|text| *text == "one allowed").count(),
        1
    );
    assert!(!texts.iter().any(|text| text == "ordinary denied"));
}
