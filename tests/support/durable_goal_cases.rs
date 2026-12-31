//! Durable submission preserves ordinary post-turn verification hooks.
use super::*;

#[test]
fn durable_receipt_is_terminal_only_after_ordinary_goal_verification() {
    let dir = temp_dir("durable-auto");
    let server = start(config(&dir));
    let admin = basic("admin", "admin-password");
    let id = session(&server, &admin);
    command(&server, &admin, &id, "goal", "finish the release");
    command(&server, &admin, &id, "goal", "verify true");

    let path = format!("/api/sessions/{id}/messages");
    let body = json!({
        "delivery":"durable",
        "operationId":format!("run-{}-goal", hans::db::now_ms().max(0)),
        "content":"continue"
    })
    .to_string();
    let (status, ack) = request(server.port, "POST", &path, &admin, Some(&body));
    assert_eq!(status, 202, "{ack}");
    let ack = json_body(&ack);
    assert_eq!(ack["status"], "started-or-unknown");
    let mut completed = false;
    for _ in 0..200 {
        let (status, text) = request(server.port, "POST", &path, &admin, Some(&body));
        let receipt = json_body(&text);
        if status == 200 {
            assert_eq!(receipt["status"], "completed", "{receipt}");
            assert_eq!(receipt["id"], ack["id"]);
            completed = true;
            break;
        }
        assert_eq!(status, 202, "{text}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(completed, "durable receipt did not complete");
    let before = detail(&server, &admin, &id);
    assert_eq!(before["goal"]["status"], "verified");
    assert_eq!(before["goal"]["lastCheck"]["ok"], true);
    assert_eq!(
        request(server.port, "POST", &path, &admin, Some(&body)).0,
        200
    );
    let after = detail(&server, &admin, &id);
    assert_eq!(before["goal"], after["goal"]);
    assert_eq!(before["messages"], after["messages"]);
}
