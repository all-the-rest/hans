//! Plugin RPC HTTP surface (#142): owner scope and uniform `404`s.
//! Local fixture only: temp config/DB, local sandbox, Basic auth.

// The shared fixture carries helpers this test does not use.
#[allow(dead_code)]
#[path = "support/http_fixture.rs"]
mod http_fixture;

use http_fixture::{basic, create_session, request_with, start, status_body};

#[test]
fn unknown_plugin_is_404_not_405() {
    let server = start("plugins-unknown");
    let auth = basic("alice", "alice-password");
    let id = create_session(server.port, &[("Authorization", &auth)], "plugin");
    let response = request_with(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/plugins/ghost"),
        &[("Authorization", &auth)],
        None,
    );
    let (status, body) = status_body(&response);
    assert_eq!(status, 404, "{body}");
    server.stop();
}

#[test]
fn foreign_session_is_404_before_the_plugin_lookup() {
    let server = start("plugins-foreign");
    let alice = basic("alice", "alice-password");
    let bob = basic("bob", "bob-password");
    let id = create_session(server.port, &[("Authorization", &alice)], "plugin");
    let response = request_with(
        server.port,
        "GET",
        &format!("/api/sessions/{id}/plugins/ghost"),
        &[("Authorization", &bob)],
        None,
    );
    let (status, body) = status_body(&response);
    assert_eq!(status, 404, "{body}");
    server.stop();
}
