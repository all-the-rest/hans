// Idle-only durable acceptance reuses the ordinary Agent turn; no HTTP or
// actual model provider is involved in these synthetic lifecycle tests.
use hans::queue_run_store::{RunReceiptError, RunReceiptStatus, RUN_RECEIPT_WINDOW_MS};

fn run_operation_id(nonce: &str) -> String {
    format!("run-{}-{nonce}", now_ms())
}

#[test]
fn accepted_idle_operation_persists_one_message_and_one_turn() {
    let f = direct_fixture();
    let provider = ScriptedProvider::new();
    provider.push_reply("ordinary reply");
    let agent = direct_agent(&f, provider.arc());
    let session = f.store.create_session("alice", "receipt run").unwrap();
    let operation = run_operation_id("operation-one");
    let lock = agent.reserve(&session.id).unwrap();
    assert_eq!(
        agent.run_accepted_operation(&session.id, "alice", &operation, "hello", None, &mut |_| {
            true
        }),
        Err(RunReceiptError::Busy)
    );
    assert!(f
        .store
        .list_messages(&session.id, "alice", 50)
        .unwrap()
        .is_empty());
    agent.release(&session.id, lock);
    let mut frames = Vec::new();
    let receipt = agent
        .run_accepted_operation(&session.id, "alice", &operation, "hello", None, &mut |event| {
            frames.push(event.clone());
            true
        })
        .unwrap();
    assert_eq!(frames.last().unwrap()["type"], "done");
    assert_eq!(frames.iter().filter(|frame| frame["type"] == "done").count(), 1);
    assert_eq!(receipt.status, RunReceiptStatus::Completed);
    assert_eq!(
        agent
            .run_accepted_operation(&session.id, "alice", &operation, "hello", None, &mut |_| {
                true
            })
            .unwrap(),
        receipt
    );
    assert_eq!(
        agent.run_accepted_operation(
            &session.id,
            "alice",
            &operation,
            "different",
            None,
            &mut |_| true
        ),
        Err(RunReceiptError::Conflict)
    );
    let expired = format!("run-{}-old", now_ms() - RUN_RECEIPT_WINDOW_MS - 1000);
    assert_eq!(
        agent.run_accepted_operation(
            &session.id,
            "alice",
            &expired,
            "old retry",
            None,
            &mut |_| true
        ),
        Err(RunReceiptError::Expired)
    );
    assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
    let rows = f.store.list_messages(&session.id, "alice", 50).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].id, rows[0].role.as_str(), rows[0].content.as_str()),
        (receipt.message_id, "user", "hello")
    );
    assert_eq!(rows[1].content, "ordinary reply");
    assert!(f
        .store
        .list_pending_queue("alice", &session.id)
        .unwrap()
        .is_empty());
    drop(agent);
    let _ = std::fs::remove_dir_all(&f.dir);
}

struct InterruptedRunProvider;
impl Provider for InterruptedRunProvider {
    fn chat(&self, _: &[Value], _: &[Value], _: &AtomicBool) -> Result<ChatResponse, String> {
        // Synthetic abrupt in-process loss after the durable start, before
        // a result can be recorded. No model or tool side effects.
        panic!("synthetic receiver ended after durable start")
    }
}

#[test]
fn receipt_with_unknown_started_outcome_is_not_replayed_after_reopen() {
    let mut f = direct_fixture();
    let session = f.store.create_session("alice", "started receipt").unwrap();
    let operation = run_operation_id("operation-interrupted");
    let first = direct_agent(&f, Arc::new(InterruptedRunProvider));
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = first.run_accepted_operation(
            &session.id,
            "alice",
            &operation,
            "preserve this",
            None,
            &mut |_| true,
        );
    }));
    assert!(stopped.is_err());
    drop(first);
    let crypto = Crypto::from_config(None, &f.config.secret, false).unwrap();
    f.store = Arc::new(Store::open_with_crypto(&f.config.db, crypto).unwrap());
    let provider = ScriptedProvider::new();
    let next = direct_agent(&f, provider.arc());
    let receipt = next
        .run_accepted_operation(
            &session.id,
            "alice",
            &operation,
            "preserve this",
            None,
            &mut |_| true,
        )
        .unwrap();
    assert_eq!(receipt.status, RunReceiptStatus::StartedOrUnknown);
    assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    let rows = f.store.list_messages(&session.id, "alice", 50).unwrap();
    assert_eq!(rows.iter().filter(|row| row.role == "user").count(), 1);
    assert_eq!(
        rows.iter().find(|row| row.role == "user").unwrap().id,
        receipt.message_id
    );
    assert!(f
        .store
        .list_pending_queue("alice", &session.id)
        .unwrap()
        .is_empty());
    drop(next);
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[test]
fn accepted_operation_interrupted_before_provider_is_not_submitted_again() {
    let f = direct_fixture();
    let provider = ScriptedProvider::new();
    let agent = direct_agent(&f, provider.arc());
    let session = f.store.create_session("alice", "interrupted run").unwrap();
    let operation = run_operation_id("operation-disconnected");
    let receipt = agent
        .run_accepted_operation(
            &session.id,
            "alice",
            &operation,
            "retained message",
            None,
            &mut |event| event["type"] != "user",
        )
        .unwrap();
    assert_eq!(receipt.status, RunReceiptStatus::Interrupted);
    assert_eq!(
        agent
            .run_accepted_operation(
                &session.id,
                "alice",
                &operation,
                "retained message",
                None,
                &mut |_| true
            )
            .unwrap(),
        receipt
    );
    assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    let rows = f.store.list_messages(&session.id, "alice", 50).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, receipt.message_id);
    assert_eq!(rows[0].content, "retained message");
    drop(agent);
    let _ = std::fs::remove_dir_all(&f.dir);
}
