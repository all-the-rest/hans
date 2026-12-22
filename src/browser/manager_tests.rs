use super::*;
use crate::browser::engine::{Context, EngineState, ResolvedProfile};
use crate::browser_sandbox::CdpPipe;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct CountingSource {
    starts: AtomicUsize,
    stops: AtomicUsize,
}

impl ProfileSource for CountingSource {
    fn ensure_ready(
        &self,
        _username: &str,
        _session_id: &str,
        _args: &[String],
    ) -> Result<ResolvedProfile, String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Err("not expected in these tests".to_string())
    }
    fn touch(&self, _username: &str, _session_id: &str) {}
    fn stop(&self, _username: &str) -> Result<bool, String> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
    fn remove_user(&self, _username: &str) -> Result<(), String> {
        Ok(())
    }
    fn stop_all(&self) -> usize {
        0
    }
}

fn test_config(browser: Value) -> Arc<crate::config::Config> {
    let dir = std::env::temp_dir().join(format!(
        "hans-manager-unit-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut value = json!({
        "secret": "0123456789abcdef0123456789abcdef",
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$1$a$b", "role": "admin"}],
        "provider": {"type": "fake"},
        "sandbox": {"dataDir": dir.join("sandboxes")},
        "browser": browser,
    });
    if value["browser"]["engine"] == "mcp" {
        // The strict browser config requires the named server to exist.
        value["mcp"] = json!({
            "servers": [{
                "name": "browser-mcp",
                "url": "http://127.0.0.1:1/mcp",
                "principalSecret": "secret",
                "permission": "browser"
            }],
            "agents": {"general": ["browser-mcp"]}
        });
    }
    Arc::new(
        crate::config::validate_config(&value, &dir.join("hans.json").to_string_lossy()).unwrap(),
    )
}

fn manager_with(browser: Value) -> (BrowserManager, Arc<CountingSource>) {
    let config = test_config(browser);
    let source = Arc::new(CountingSource {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let manager = BrowserManager::with_test_source(
        config.clone(),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
        source.clone(),
        Duration::from_millis(10),
        Arc::new(|| 0),
    );
    (manager, source)
}

fn install_context(manager: &BrowserManager, session: &str, last_used: u64) {
    manager.inner.lock().unwrap().contexts.insert(
        ("alice".to_string(), session.to_string()),
        Arc::new(Mutex::new(Context {
            state: EngineState::Ready,
            last_used_ms: last_used,
            ..Default::default()
        })),
    );
}

/// Profile source with at most one CDP pipe (like the real registry) and a
/// ready profile, so `cdp_client` is exercised without a live browser.
struct PipeSource {
    pipe: Mutex<Option<CdpPipe>>,
    stops: AtomicUsize,
}

impl ProfileSource for PipeSource {
    fn ensure_ready(
        &self,
        _username: &str,
        _session_id: &str,
        _args: &[String],
    ) -> Result<ResolvedProfile, String> {
        Ok(resolved_for_pipe_test())
    }
    fn touch(&self, _username: &str, _session_id: &str) {}
    fn take_pipe(&self, _username: &str) -> Option<CdpPipe> {
        self.pipe.lock().unwrap().take()
    }
    fn stop(&self, _username: &str) -> Result<bool, String> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
    fn remove_user(&self, _username: &str) -> Result<(), String> {
        Ok(())
    }
    fn stop_all(&self) -> usize {
        0
    }
}

fn resolved_for_pipe_test() -> ResolvedProfile {
    ResolvedProfile {
        // Pipe mode never touches this: a socket fallback would try to
        // connect here and fail with a different error.
        socket_path: std::path::PathBuf::from("/nonexistent/hans-cdp.sock"),
        expected_peer_uid: 0,
        state: EngineState::Ready,
    }
}

fn manager_with_pipe_source(pipe: Option<CdpPipe>) -> (BrowserManager, Arc<PipeSource>) {
    let config = test_config(json!({"sandbox": {"transport": "pipe"}}));
    let source = Arc::new(PipeSource {
        pipe: Mutex::new(pipe),
        stops: AtomicUsize::new(0),
    });
    let manager = BrowserManager::with_test_source(
        config.clone(),
        Arc::new(crate::mcp::McpManager::new(&config.mcp)),
        source.clone(),
        Duration::from_millis(10),
        Arc::new(|| 0),
    );
    (manager, source)
}

fn install_owner_pipe(manager: &BrowserManager) {
    manager.inner.lock().unwrap().owner_pipes.insert(
        "alice".to_string(),
        OwnerPipe {
            client: Arc::new(crate::browser::cdp::CdpClient::stub()),
            buffers: EventBuffers::default(),
        },
    );
}

fn install_cdp_context(manager: &BrowserManager, session: &str, last_used: u64) {
    manager.inner.lock().unwrap().contexts.insert(
        ("alice".to_string(), session.to_string()),
        Arc::new(Mutex::new(Context {
            state: EngineState::Ready,
            last_used_ms: last_used,
            client: Some(Arc::new(crate::browser::cdp::CdpClient::stub())),
            ..Default::default()
        })),
    );
}

#[test]
fn pipe_transport_shares_one_client_per_owner() {
    // `cat` echoes the enable requests back as replies, so the pipe client
    // completes without a real browser.
    let mut child = std::process::Command::new("/bin/cat")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = CdpPipe {
        stdin: child.stdin.take().unwrap(),
        stdout: child.stdout.take().unwrap(),
    };
    let (manager, _source) = manager_with_pipe_source(Some(pipe));
    let resolved = resolved_for_pipe_test();
    let (first, first_buffers) = manager.cdp_client("alice", &resolved).unwrap();
    let (second, second_buffers) = manager.cdp_client("alice", &resolved).unwrap();
    assert!(
        Arc::ptr_eq(&first, &second),
        "all sessions of one owner must share the single browser pipe"
    );
    assert!(Arc::ptr_eq(&first_buffers.console, &second_buffers.console));
    assert_eq!(manager.inner.lock().unwrap().owner_pipes.len(), 1);
    drop(first);
    drop(second);
    drop(manager);
    let _ = child.wait();
}

#[test]
fn missing_pipe_fails_closed_without_socket_fallback() {
    let (manager, source) = manager_with_pipe_source(None);
    let error = manager
        .cdp_client("alice", &resolved_for_pipe_test())
        .err()
        .unwrap();
    assert_eq!(error, BROWSER_PIPE_ERROR);
    assert_eq!(
        source.stops.load(Ordering::SeqCst),
        1,
        "the owner browser must be stopped so the next call starts fresh"
    );
    assert!(manager.inner.lock().unwrap().owner_pipes.is_empty());
}

#[test]
fn closed_cached_pipe_is_replaced_from_a_fresh_browser_pipe() {
    let mut child = std::process::Command::new("/bin/cat")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = CdpPipe {
        stdin: child.stdin.take().unwrap(),
        stdout: child.stdout.take().unwrap(),
    };
    let (manager, _source) = manager_with_pipe_source(Some(pipe));
    install_owner_pipe(&manager);
    let stale = {
        let inner = manager.inner.lock().unwrap();
        inner.owner_pipes.get("alice").unwrap().client.clone()
    };
    stale.close();
    let (client, _buffers) = manager
        .cdp_client("alice", &resolved_for_pipe_test())
        .unwrap();
    assert!(
        !Arc::ptr_eq(&client, &stale),
        "a closed cached client must be replaced, not reused"
    );
    assert!(!client.is_closed());
    drop(client);
    drop(manager);
    let _ = child.wait();
}

#[test]
fn closed_cached_pipe_without_replacement_stops_the_browser() {
    let (manager, source) = manager_with_pipe_source(None);
    install_owner_pipe(&manager);
    manager
        .inner
        .lock()
        .unwrap()
        .owner_pipes
        .get("alice")
        .unwrap()
        .client
        .close();
    let error = manager
        .cdp_client("alice", &resolved_for_pipe_test())
        .err()
        .unwrap();
    assert_eq!(error, BROWSER_PIPE_ERROR);
    assert_eq!(
        source.stops.load(Ordering::SeqCst),
        1,
        "the owner browser must be stopped so the next call starts fresh"
    );
    assert!(manager.inner.lock().unwrap().owner_pipes.is_empty());
}

#[test]
fn owner_pipes_are_cleaned_up_on_reap_remove_and_shutdown() {
    let (manager, _source) = manager_with(json!({"idleTTL": 1, "sandbox": {"idleTTL": 1}}));
    install_context(&manager, "ses_1", 0);
    install_owner_pipe(&manager);
    manager.reap_idle(1_000_000);
    assert!(
        manager.inner.lock().unwrap().owner_pipes.is_empty(),
        "idle reap must drop the pipe of the stopped browser"
    );

    install_owner_pipe(&manager);
    manager.remove_user("alice").unwrap();
    assert!(
        manager.inner.lock().unwrap().owner_pipes.is_empty(),
        "owner removal must drop the pipe"
    );

    install_owner_pipe(&manager);
    manager.stop_all();
    assert!(
        manager.inner.lock().unwrap().owner_pipes.is_empty(),
        "shutdown must drop the pipe"
    );
}

#[test]
fn contended_reap_keeps_expired_context_for_the_next_tick() {
    let (manager, source) = manager_with(json!({"idleTTL": 1, "sandbox": {"idleTTL": 1}}));
    install_context(&manager, "ses_1", 0);
    let drive = manager.acquire_drive_lock("alice");
    let guard = drive.lock().unwrap();
    manager.reap_idle(1_000_000);
    assert_eq!(
        manager.context_count(),
        1,
        "a contended tick must keep the context so the next tick retries"
    );
    assert_eq!(source.stops.load(Ordering::SeqCst), 0);
    drop(guard);
    manager.reap_idle(1_000_000);
    assert_eq!(manager.context_count(), 0);
    assert_eq!(source.stops.load(Ordering::SeqCst), 1);
}

#[test]
fn manager_idle_ttl_never_outlives_the_profile_sandbox_ttl() {
    let (manager, _source) = manager_with(json!({"idleTTL": 300, "sandbox": {"idleTTL": 1}}));
    install_context(&manager, "ses_1", 0);
    manager.reap_idle(2_000);
    assert_eq!(
        manager.context_count(),
        0,
        "the profile TTL must not stop the process under a Ready context"
    );
}

#[test]
fn transient_cdp_errors_stay_retryable_but_capability_gaps_are_sticky() {
    let (manager, _source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let mut inner = manager.inner.lock().unwrap();
    let reservation = Reservation {
        forget_epoch: 0,
        owner_generation: 0,
    };
    let mut state_after = |error: &str| {
        manager.record_failure(&mut inner, &key, error, reservation);
        let context = inner.contexts.get(&key).unwrap().clone();
        let state = context.lock().unwrap().state;
        state
    };
    // A peer-credential read failure is transient: retry, don't stick.
    assert_eq!(
        state_after("browser CDP peer credentials unavailable"),
        EngineState::Failed
    );
    assert_eq!(
        state_after("browser CDP socket unavailable: connection refused"),
        EngineState::Failed
    );
    // A spawner thread that could not be created is not cached (the
    // OnceLock stays empty), so the next call retries: keep it retryable.
    // Use the real `io::Error` Display form, which appends the errno.
    let spawn_error = format!(
        "cannot start browser spawner thread: {}",
        std::io::Error::from_raw_os_error(libc::EAGAIN)
    );
    assert_eq!(state_after(&spawn_error), EngineState::Failed);
    // A transient helper-spawn failure also contains "sandbox" but is not a
    // capability gap: it must stay retryable.
    let helper_spawn_error = format!(
        "cannot start browser sandbox helper: {}",
        std::io::Error::from_raw_os_error(libc::EAGAIN)
    );
    assert_eq!(state_after(&helper_spawn_error), EngineState::Failed);
    // Once the process-lifetime spawner thread is dead, a retry can never
    // recover: sticky, not retryable.
    assert_eq!(
        state_after(crate::sandbox::BROWSER_SPAWNER_DEAD),
        EngineState::Unsupported
    );
    // A sandbox/policy gap would fail identically on retry.
    assert_eq!(
        state_after("browser sandbox unavailable: local runtime"),
        EngineState::Unsupported
    );
    assert_eq!(
        state_after("sandbox.allowNetwork is false"),
        EngineState::Unsupported
    );
}

#[test]
fn forget_epoch_invalidates_a_start_that_reserved_before_the_drop() {
    let (manager, _source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    manager.forget_session("alice", "ses_1");
    let current = {
        let inner = manager.inner.lock().unwrap();
        inner.forgotten.get(&key).copied().unwrap_or(0)
    };
    assert_ne!(
        reservation.forget_epoch, current,
        "the drop must be visible to the start"
    );
    // Draining the reservation prunes the tombstone again.
    {
        let mut inner = manager.inner.lock().unwrap();
        manager.release(&mut inner, "alice");
    }
    assert!(manager.inner.lock().unwrap().forgotten.is_empty());
}

#[test]
fn a_start_reserving_after_the_drop_is_stopped_by_session_existence() {
    let (manager, _source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    // Keep one drive in flight so `forget_session` records a tombstone,
    // then reserve again: this second start reads the bumped epoch as its
    // baseline and the epoch comparison alone would accept it.
    let _first = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    manager.forget_session("alice", "ses_1");
    let second = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    let inner = manager.inner.lock().unwrap();
    assert!(
        !inner.install_allowed(&key, second, false),
        "the deleted session row must win over the post-drop baseline"
    );
    assert!(
        inner.install_allowed(&key, second, true),
        "a failed deletion keeps the session usable"
    );
}

#[test]
fn owner_generation_invalidates_a_start_that_reserved_before_the_delete() {
    let (manager, source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    manager.remove_user("alice").unwrap();
    {
        let inner = manager.inner.lock().unwrap();
        assert!(
            !inner.install_allowed(&key, reservation, true),
            "a call waiting on the drive lock must not recreate the profile"
        );
    }
    // The stale start is refused before it reaches the source.
    let drive = manager.acquire_drive_lock("alice");
    let _drive = drive.lock().unwrap();
    assert_eq!(
        manager.ensure_context("alice", "ses_1", reservation),
        Err(BROWSER_START_ERROR.to_string())
    );
    assert_eq!(source.starts.load(Ordering::SeqCst), 0);
    // A reservation taken after the deletion is new activity.
    let fresh = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    assert!(manager
        .inner
        .lock()
        .unwrap()
        .install_allowed(&key, fresh, true));
}

#[test]
fn restart_holds_do_not_outlive_owner_removal_or_shutdown() {
    let (manager, _source) = manager_with(json!({}));
    manager.clear_owner_data("alice").unwrap();
    assert!(
        manager.starts_held("alice"),
        "a profile delete holds implicit starts"
    );
    // User removal drops the hold: a recreated account of the same name must
    // start normally (#158).
    manager.remove_user("alice").unwrap();
    assert!(
        !manager.starts_held("alice"),
        "the hold must not survive the owner removal"
    );
    manager.clear_owner_data("alice").unwrap();
    assert!(manager.starts_held("alice"));
    manager.stop_all();
    assert!(
        !manager.starts_held("alice"),
        "shutdown resets the in-memory restart hold"
    );
}

#[test]
fn profile_delete_holds_implicit_starts_until_an_explicit_open() {
    let (manager, source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    manager.clear_owner_data("alice").unwrap();
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    let drive = manager.acquire_drive_lock("alice");
    let _drive = drive.lock().unwrap();
    assert_eq!(
        manager.ensure_context("alice", "ses_1", reservation),
        Err(BROWSER_START_ERROR.to_string()),
        "an implicit start after the owner deletion must be refused"
    );
    assert_eq!(
        source.starts.load(Ordering::SeqCst),
        0,
        "the hold is checked before any source/start call"
    );
    // browser_open lifts the hold; the same start path then reaches the
    // source again (the counting source deliberately fails afterwards).
    manager.lift_start_hold("alice");
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    let _ = manager.ensure_context("alice", "ses_1", reservation);
    assert_eq!(source.starts.load(Ordering::SeqCst), 1);
}

#[test]
fn a_forgotten_session_never_regains_a_context_through_a_failure() {
    let (manager, _source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let mut inner = manager.inner.lock().unwrap();
    inner.forgotten.insert(key.clone(), 1);
    manager.record_failure(
        &mut inner,
        &key,
        "browser start refused",
        Reservation {
            forget_epoch: 0,
            owner_generation: 0,
        },
    );
    assert!(!inner.contexts.contains_key(&key));
}

#[test]
fn a_failure_after_the_owner_generation_bump_is_not_installed() {
    let (manager, _source) = manager_with(json!({}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    manager.remove_user("alice").unwrap();
    let mut inner = manager.inner.lock().unwrap();
    manager.record_failure(&mut inner, &key, "browser start refused", reservation);
    assert!(
        !inner.contexts.contains_key(&key),
        "a call that reserved before the owner deletion must not install a Failed context"
    );
}

#[test]
fn the_post_delete_forget_invalidates_a_start_reserved_between_the_two_bumps() {
    // http.rs forgets twice around the DB delete: once before, once after.
    // A start can reserve between them (the row still existed for its
    // existence check), so only the second bump invalidates it. The second
    // bump goes through the exact helper http.rs calls.
    let (manager, _source) = manager_with(json!({"maxConcurrentPerUser": 8}));
    let key = ("alice".to_string(), "ses_1".to_string());
    let _first = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    manager.forget_session("alice", "ses_1");
    let between = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    // A recreated id is a new session: the helper must not bump or clean up.
    assert!(!crate::http::session_cleanup::forget_deleted_session(
        &manager,
        "alice",
        "ses_1",
        Ok(true)
    ));
    assert!(
        manager
            .inner
            .lock()
            .unwrap()
            .install_allowed(&key, between, true),
        "a recreated session keeps its fresh context"
    );
    // The id is really gone: the post-delete bump invalidates the start.
    assert!(crate::http::session_cleanup::forget_deleted_session(
        &manager,
        "alice",
        "ses_1",
        Ok(false)
    ));
    assert!(
        !manager
            .inner
            .lock()
            .unwrap()
            .install_allowed(&key, between, true),
        "the post-delete bump must invalidate a start reserved after the first one"
    );
    // A lookup error forgets too: the anti-TOCTOU bump wins over availability.
    let after_error = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    assert!(crate::http::session_cleanup::forget_deleted_session(
        &manager,
        "alice",
        "ses_1",
        Err("store lookup failed".to_string())
    ));
    assert!(
        !manager
            .inner
            .lock()
            .unwrap()
            .install_allowed(&key, after_error, true),
        "a lookup error must forget instead of trusting the id"
    );
}

#[test]
fn a_ready_cdp_context_fast_path_does_not_read_the_store() {
    // Production only calls ensure_context from the CDP paths, so the fast
    // path must be exercised with a live CDP client, not via the MCP engine.
    let (mut manager, _source) = manager_with(json!({}));
    install_cdp_context(&manager, "ses_1", 0);
    let checks = Arc::new(AtomicUsize::new(0));
    let counted = checks.clone();
    manager.set_session_check(Arc::new(move |_, _| {
        counted.fetch_add(1, Ordering::SeqCst);
        true
    }));
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager
            .reserve(&mut inner, "alice", &("alice".into(), "ses_1".into()))
            .unwrap()
    };
    manager
        .ensure_context("alice", "ses_1", reservation)
        .unwrap();
    assert_eq!(
        checks.load(Ordering::SeqCst),
        0,
        "a Ready CDP context must not pay for the reservation pre-check's store read"
    );
}

#[test]
fn a_ready_fast_path_respects_a_reservation_from_before_a_forget() {
    let (manager, _source) = manager_with(json!({}));
    install_cdp_context(&manager, "ses_1", 0);
    let key = ("alice".to_string(), "ses_1".to_string());
    let reservation = {
        let mut inner = manager.inner.lock().unwrap();
        manager.reserve(&mut inner, "alice", &key).unwrap()
    };
    // A deletion (and a later recreated session) owns the installed context;
    // the stale reservation must not ride it through the fast path.
    {
        let mut inner = manager.inner.lock().unwrap();
        inner.next_forget = 1;
        inner.forgotten.insert(key.clone(), 1);
    }
    assert_eq!(
        manager.ensure_context("alice", "ses_1", reservation),
        Err(BROWSER_START_ERROR.to_string())
    );
}
