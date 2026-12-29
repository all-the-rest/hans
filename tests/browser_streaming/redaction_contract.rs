use super::*;

#[test]
fn failed_preparation_never_requests_screenshot() {
    for mode in [1, 2, 3] {
        let fx = engine_fixture();
        let attach = fx
            .attachments
            .attach("alice", "ses_1", "browser", 4, json!({}))
            .unwrap();
        open_tab(&fx);
        fx.state.prepare_mode.store(mode, Ordering::SeqCst);
        assert!(fx
            .pump
            .capture_once("alice", "ses_1", &attach.attachment_id)
            .is_err());
        assert!(!fx
            .state
            .methods()
            .iter()
            .any(|method| method == "Page.captureScreenshot"));
        assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 0);
    }
}

#[test]
fn invalidated_still_is_discarded_and_each_retry_prepares_again() {
    let fx = engine_fixture();
    let attach = fx
        .attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    open_tab(&fx);
    fx.state.verify_ok.store(false, Ordering::SeqCst);
    assert!(fx
        .pump
        .capture_once("alice", "ses_1", &attach.attachment_id)
        .is_err());
    assert_eq!(fx.state.params("Page.captureScreenshot").len(), 1);
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 0);
    fx.clock.fetch_add(200, Ordering::Relaxed);
    fx.state.verify_ok.store(true, Ordering::SeqCst);
    assert!(fx
        .pump
        .capture_once("alice", "ses_1", &attach.attachment_id)
        .unwrap()
        .is_some());
    let scripts: Vec<_> = fx
        .state
        .params("Runtime.evaluate")
        .into_iter()
        .filter(|p| p["contextId"] == 42)
        .collect();
    assert_eq!(scripts.len(), 4);
    for pair in scripts.as_chunks::<2>().0 {
        assert!(pair[0]["expression"]
            .as_str()
            .unwrap()
            .contains("setProperty"));
        assert!(pair[1]["expression"]
            .as_str()
            .unwrap()
            .contains("state.check()"));
    }
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 1);
}
