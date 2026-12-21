use super::*;

#[test]
fn signin_route_is_strict_owner_and_controller_only() {
    let server = start_server("signin");
    let session = server.app.store.create_session("alice", "browser").unwrap();
    let attach = server
        .app
        .attachments
        .attach("alice", &session.id, "browser", 4, json!({}))
        .unwrap();
    let path = format!("/api/sessions/{}/browser/signin", session.id);
    let marker = "signin-secret-marker-153";
    let valid = json!({
        "attachmentID": attach.attachment_id,
        "tabID": "tab-1",
        "username": "alice",
        "password": marker,
        "submit": true,
    });

    // Strict body: unknown field, wrong credential type.
    let mut unknown = valid.clone();
    unknown["url"] = json!("https://example.invalid");
    assert_eq!(
        request(
            server.port,
            "POST",
            &path,
            &basic("alice"),
            Some(&unknown.to_string())
        )
        .0,
        400
    );
    let mut wrong = valid.clone();
    wrong["password"] = json!(42);
    assert_eq!(
        request(
            server.port,
            "POST",
            &path,
            &basic("alice"),
            Some(&wrong.to_string())
        )
        .0,
        400
    );

    // Foreign owner/session is invisible.
    assert_eq!(
        request(
            server.port,
            "POST",
            &path,
            &basic("bob"),
            Some(&valid.to_string())
        )
        .0,
        404
    );

    // A viewer attachment can never hand off credentials.
    let viewer = server
        .app
        .attachments
        .attach_with_role(
            "alice",
            &session.id,
            "browser",
            4,
            json!({}),
            hans::attachment::AttachmentRole::Viewer,
        )
        .unwrap();
    let mut viewer_body = valid.clone();
    viewer_body["attachmentID"] = json!(viewer.attachment_id);
    assert_eq!(
        request(
            server.port,
            "POST",
            &path,
            &basic("alice"),
            Some(&viewer_body.to_string())
        )
        .0,
        409
    );
    assert!(server
        .app
        .attachments
        .require_attachment("alice", &session.id, "browser")
        .is_ok());

    // Valid controller body, but this fixture has no browser engine: fixed
    // 409 and the credential appears in neither the response nor the events.
    let subscription = server.app.events.subscribe("alice", Some(0));
    let (status, _, body) = request(
        server.port,
        "POST",
        &path,
        &basic("alice"),
        Some(&valid.to_string()),
    );
    assert_eq!(status, 409);
    assert!(!body.contains(marker));
    let mut events = String::new();
    while let Ok(event) = subscription.rx.try_recv() {
        events.push_str(&event.to_string());
    }
    assert!(!events.contains(marker), "credential never reaches the bus");

    // `plan` sessions are rejected before any credential is driven.
    let plan = server
        .app
        .store
        .create_agent_session("alice", "plan session", "plan", None)
        .unwrap();
    let plan_attach = server
        .app
        .attachments
        .attach("alice", &plan.id, "browser", 4, json!({}))
        .unwrap();
    let plan_body = json!({
        "attachmentID": plan_attach.attachment_id,
        "tabID": "tab-1",
        "password": marker,
    });
    let (plan_status, _, plan_response) = request(
        server.port,
        "POST",
        &format!("/api/sessions/{}/browser/signin", plan.id),
        &basic("alice"),
        Some(&plan_body.to_string()),
    );
    assert_eq!(plan_status, 403, "{plan_response}");
}
