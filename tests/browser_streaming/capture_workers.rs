use super::*;
use hans::browser::frames::FrameWorkers;
use std::time::Instant;

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for fixture");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn open_owner(fx: &EngineFixture, owner: &str, session: &str) {
    fx.manager
        .call(
            "browser_open",
            &json!({"url":"http://example.test/fixture"}),
            owner,
            session,
            "general",
            &["browser".to_string()],
            None,
            &Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
}

#[test]
fn slow_owner_does_not_block_another_owner_or_maintenance() {
    let fx = engine_fixture();
    open_owner(&fx, "alice", "ses_1");
    open_owner(&fx, "alice", "ses_3");
    open_owner(&fx, "bob", "ses_2");
    fx.attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let mut workers = FrameWorkers::new(fx.pump.clone(), Arc::new(AtomicBool::new(false)));
    fx.state.delay_next.store(true, Ordering::SeqCst);
    assert_eq!(workers.tick(), 1);
    wait_until(|| fx.state.delayed.load(Ordering::SeqCst));
    fx.attachments
        .attach("alice", "ses_3", "browser", 4, json!({}))
        .unwrap();
    fx.attachments
        .attach("bob", "ses_2", "browser", 4, json!({}))
        .unwrap();
    fx.clock.fetch_add(200, Ordering::Relaxed);
    assert_eq!(workers.tick(), 1, "only the second owner can start");
    wait_until(|| fx.artifacts.count_for_session("bob", "ses_2") == 1);
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 0);
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_3"), 0);
    let manager = fx.manager.clone();
    let now = fx.clock.load(Ordering::Relaxed) as u64;
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        manager.reap_idle(now);
        done.send(()).unwrap();
    });
    let maintenance = finished.recv_timeout(Duration::from_secs(1));
    fx.state.release_capture.store(true, Ordering::SeqCst);
    maintenance.expect("reaping must not wait on the slow owner's CDP");
    wait_until(|| fx.artifacts.count_for_session("alice", "ses_1") == 1);
    wait_until(|| {
        workers.tick();
        fx.artifacts.count_for_session("alice", "ses_3") == 1
    });
    workers.shutdown();
}

#[test]
fn cancellation_drains_without_publishing_a_late_frame() {
    let fx = engine_fixture();
    open_owner(&fx, "alice", "ses_1");
    fx.attachments
        .attach("alice", "ses_1", "browser", 4, json!({}))
        .unwrap();
    let mut workers = FrameWorkers::new(fx.pump.clone(), Arc::new(AtomicBool::new(false)));
    fx.state.delay_next.store(true, Ordering::SeqCst);
    assert_eq!(workers.tick(), 1);
    wait_until(|| fx.state.delayed.load(Ordering::SeqCst));
    workers.shutdown();
    fx.state.release_capture.store(true, Ordering::SeqCst);
    assert_eq!(workers.tick(), 0);
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 0);
}

#[test]
fn fast_captures_rotate_all_sessions_across_ticks() {
    let fx = engine_fixture();
    for (owner, session) in [("alice", "ses_1"), ("alice", "ses_3"), ("bob", "ses_2")] {
        open_owner(&fx, owner, session);
        fx.attachments
            .attach(owner, session, "browser", 4, json!({}))
            .unwrap();
    }
    let mut workers = FrameWorkers::new(fx.pump.clone(), Arc::new(AtomicBool::new(false)));
    for index in 1..=6 {
        fx.clock.fetch_add(200, Ordering::Relaxed);
        assert_eq!(workers.tick(), 2);
        wait_until(|| {
            fx.artifacts.count_for_session("alice", "ses_1")
                + fx.artifacts.count_for_session("alice", "ses_3")
                == index
                && fx.artifacts.count_for_session("bob", "ses_2") == index
        });
        // A regular production reaper tick waits 200ms; allow the worker
        // that just inserted its frame to exit before the next tick.
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_1"), 3);
    assert_eq!(fx.artifacts.count_for_session("alice", "ses_3"), 3);
    assert_eq!(fx.artifacts.count_for_session("bob", "ses_2"), 6);
    workers.shutdown();
}
