//! #158: an owner profile deletion must outrank the frame pump.
//!
//! The pump is attachment-driven, so the attachment that was active during
//! `DELETE /api/sessions/:id/browser/profile` still exists afterwards. Its
//! next tick must not start a new browser and recreate the profile; only an
//! explicit start (`browser_open` or a new attachment) may.

use super::*;

fn tick(fx: &EngineFixture) {
    fx.clock.fetch_add(1_000, Ordering::Relaxed);
}

fn starts(fx: &EngineFixture) -> usize {
    fx.source.starts.lock().unwrap().len()
}

#[test]
fn profile_delete_holds_the_pump_for_the_same_attachment() {
    let fx = engine_fixture();
    let attach = fx
        .attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let _tab = open_tab(&fx);
    assert!(fx
        .pump
        .capture_once("alice", "ses_1", &attach.attachment_id)
        .unwrap()
        .is_some());
    let after_capture = starts(&fx);

    // Handler order: pump cleanup first, then the manager's owner deletion.
    fx.pump.remove_user("alice");
    fx.manager.clear_owner_data("alice").unwrap();
    for _ in 0..3 {
        tick(&fx);
        assert_eq!(
            fx.pump.pump(),
            0,
            "the pump must not restart the deleted profile"
        );
    }
    assert_eq!(starts(&fx), after_capture, "no start after the deletion");

    // An explicit browser_open is owner intent to start again.
    tick(&fx);
    let _tab = open_tab(&fx);
    assert_eq!(starts(&fx), after_capture + 1, "browser_open starts again");
    tick(&fx);
    assert_eq!(
        fx.pump.pump(),
        1,
        "the pump resumes after the explicit start"
    );
}

#[test]
fn a_new_attachment_lifts_the_hold() {
    let fx = engine_fixture();
    let first = fx
        .attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let _tab = open_tab(&fx);
    assert!(fx
        .pump
        .capture_once("alice", "ses_1", &first.attachment_id)
        .unwrap()
        .is_some());
    let after_capture = starts(&fx);
    fx.pump.remove_user("alice");
    fx.manager.clear_owner_data("alice").unwrap();
    tick(&fx);
    assert_eq!(fx.pump.pump(), 0);

    // A different attachment is a new explicit start, not the held one:
    // the pump may start the browser again (the fresh context has no tab
    // yet, so this tick captures nothing).
    fx.attachments
        .detach("alice", "ses_1", &first.attachment_id)
        .unwrap();
    let second = fx
        .attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    assert_ne!(first.attachment_id, second.attachment_id);
    tick(&fx);
    fx.pump.pump();
    assert_eq!(
        starts(&fx),
        after_capture + 1,
        "a new attachment starts the browser again"
    );
}
