//! Host-global and effect tests for the psychoscript plugin runtime
//! (`psycho_plugin_host.rs`). A `#[path]` child of `psycho_plugin_tests`.

use super::*;
use serde_json::Value;

fn command(plugin: &PsychoPlugin, store: &Arc<Store>, session: &crate::db::Session, args: &str) {
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    let mut view = PluginCommand::new(
        PluginSession::new(store, session, plugin),
        &sandbox,
        10,
        &mut emit,
    );
    plugin
        .run_command(&mut view, &plugin.manifest().name, args)
        .unwrap();
}

const NARROW: &str = r#"// hans-plugin: {"name":"narrow","version":"1.0.0","apiVersion":"1","capabilities":["commands","emit"],"entries":["command"]}
function command(args, ctx) {
  hans.emit({
    type: "narrow",
    exec: typeof hans.exec,
    state: typeof hans.state,
    audit: typeof hans.audit,
    enqueue: typeof hans.enqueue,
    note: typeof hans.note,
    emit: typeof hans.emit,
    session: typeof hans.session
  });
}
"#;

#[test]
fn undeclared_capabilities_are_absent_globals() {
    let (store, session) = store_with_session("narrow");
    let plugin = load(NARROW);
    let sandbox = sandbox();
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            10,
            &mut emit,
        );
        plugin.run_command(&mut view, "narrow", "").unwrap();
    }
    let events = events.lock().unwrap();
    let frame = &events[0];
    for absent in ["exec", "state", "audit", "enqueue"] {
        assert_eq!(
            frame[absent], "undefined",
            "{absent} must be absent, not a refusing function"
        );
    }
    assert_eq!(frame["note"], "function");
    assert_eq!(frame["emit"], "function");
    assert_eq!(frame["session"], "object");
}

const EFFECTS: &str = r#"// hans-plugin: {"name":"effects","version":"1.0.0","apiVersion":"1","capabilities":["commands","audit","emit"],"entries":["command"]}
function command(args, ctx) {
  hans.audit("ran");
  hans.note("owner-bound note");
}
"#;

#[test]
fn effects_are_attributed_to_the_session_owner() {
    let (store, session) = store_with_session("owner");
    let plugin = load(EFFECTS);
    command(&plugin, &store, &session, "");
    let audit_owner: String = store
        .connection()
        .query_row(
            "SELECT username FROM audit_log WHERE action = 'plugin.effects.ran'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audit_owner, "alice");
    let messages = store.list_messages(&session.id, "alice", 10).unwrap();
    assert!(messages
        .iter()
        .any(|message| message.content.contains("owner-bound note")));
}

const ENQUEUE: &str = r#"// hans-plugin: {"name":"enqueue","version":"1.0.0","apiVersion":"1","capabilities":["turnHook"],"entries":["afterTurn"]}
function afterTurn(ctx) { hans.enqueue("follow up"); }
"#;

#[test]
fn turn_hook_can_enqueue_an_owner_scoped_prompt() {
    let (store, session) = store_with_session("enqueue");
    let plugin = load(ENQUEUE);
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
            4,
        );
        plugin.after_turn(&mut turn).unwrap();
    }
    let queued = store.list_pending_queue("alice", &session.id).unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].text, "follow up");
    assert!(store
        .list_pending_queue("bob", &session.id)
        .unwrap()
        .is_empty());
}

const ENQUEUE_TWICE: &str = r#"// hans-plugin: {"name":"twice","version":"1.0.0","apiVersion":"1","capabilities":["turnHook"],"entries":["afterTurn"]}
function afterTurn(ctx) {
  hans.enqueue("first");
  hans.enqueue("second");
}
"#;

#[test]
fn enqueue_is_capped_per_turn_hook() {
    let (store, session) = store_with_session("enqueue-cap");
    let plugin = load(ENQUEUE_TWICE);
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    let error = {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
            4,
        );
        plugin.after_turn(&mut turn).unwrap_err()
    };
    assert!(error.contains("limited"), "{error}");
    let queued = store.list_pending_queue("alice", &session.id).unwrap();
    assert_eq!(queued.len(), 1, "only the first enqueue is accepted");
    assert_eq!(queued[0].text, "first");
}

const CAS: &str = r#"// hans-plugin: {"name":"cas","version":"1.0.0","apiVersion":"1","capabilities":["commands","sessionState","rpc","emit"],"entries":["command","rpc"]}
function command(args, ctx) {
  const parts = args.split(" ");
  if (parts[0] === "save") {
    hans.state.save({ n: Number(parts[1]) });
  } else if (parts[0] === "cas") {
    const result = hans.state.saveIfCurrent({ n: Number(parts[1]) }, Number(parts[2]));
    hans.note("cas:" + String(result));
  }
}
function rpc(method, params) { return hans.state.loadStamped(); }
"#;

#[test]
fn state_cas_round_trips_and_a_stale_stamp_never_wins() {
    let (store, session) = store_with_session("cas");
    let plugin = load(CAS);
    assert_eq!(
        plugin
            .rpc(
                &PluginSession::new(&store, &session, plugin.as_ref()),
                "get",
                &json!({})
            )
            .unwrap(),
        Value::Null,
        "loadStamped is null without a row"
    );

    command(&plugin, &store, &session, "save 1");
    let (value, stamp) = crate::plugin_state::load_stamped(&store, "cas", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(value, json!({"n": 1}));

    // The stamp that was read wins.
    command(&plugin, &store, &session, &format!("cas 2 {stamp}"));
    let (value, next) = crate::plugin_state::load_stamped(&store, "cas", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(value, json!({"n": 2}));
    assert!(next > stamp);

    // A result computed from the old stamp loses against the newer row.
    command(&plugin, &store, &session, &format!("cas 9 {stamp}"));
    let (value, unchanged) = crate::plugin_state::load_stamped(&store, "cas", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(value, json!({"n": 2}));
    assert_eq!(unchanged, next);

    let stamped = plugin
        .rpc(
            &PluginSession::new(&store, &session, plugin.as_ref()),
            "get",
            &json!({}),
        )
        .unwrap();
    assert_eq!(stamped["state"], json!({"n": 2}));
    assert_eq!(stamped["stamp"], next);
}

fn command_note(
    plugin: &PsychoPlugin,
    store: &Arc<Store>,
    session: &crate::db::Session,
    args: &str,
) -> Value {
    let sandbox = sandbox();
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut view = PluginCommand::new(
            PluginSession::new(store, session, plugin),
            &sandbox,
            10,
            &mut emit,
        );
        plugin
            .run_command(&mut view, &plugin.manifest().name, args)
            .unwrap();
    }
    let events = events.lock().unwrap();
    serde_json::from_str(events[0]["message"]["content"].as_str().unwrap()).unwrap()
}

const MAX_BYTES: &str = r#"// hans-plugin: {"name":"cap","version":"1.0.0","apiVersion":"1","capabilities":["commands","sandboxExec","emit"],"entries":["command"]}
function command(args, ctx) {
  const options = args === "" ? undefined : JSON.parse(args);
  const result = options === undefined
    ? hans.exec("printf 'abcdefghijklmnopqrstuvwxyz'")
    : hans.exec("printf 'abcdefghijklmnopqrstuvwxyz'", options);
  hans.note(JSON.stringify({ stdout: result.stdout, truncated: result.truncated }));
}
"#;

#[test]
fn exec_max_bytes_is_downward_only_and_validated() {
    let (store, session) = store_with_session("max-bytes");
    let plugin = load(MAX_BYTES);

    let full = command_note(&plugin, &store, &session, "");
    assert_eq!(full["stdout"], "abcdefghijklmnopqrstuvwxyz");
    assert_eq!(full["truncated"], false);

    let capped = command_note(&plugin, &store, &session, r#"{"maxBytes":4}"#);
    assert!(capped["stdout"].as_str().unwrap().starts_with("abcd"));
    assert_eq!(capped["truncated"], true);

    // Asking for more than the sandbox cap is clamped down, never raised.
    let clamped = command_note(&plugin, &store, &session, r#"{"maxBytes":1000000}"#);
    assert_eq!(clamped["stdout"], "abcdefghijklmnopqrstuvwxyz");
    assert_eq!(clamped["truncated"], false);

    for bad in [
        r#"{"maxBytes":0}"#,
        r#"{"maxBytes":-1}"#,
        r#"{"maxBytes":"x"}"#,
        r#"{"other":1}"#,
        r#""text""#,
    ] {
        let sandbox = sandbox();
        let mut emit = |_event: &Value| true;
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            10,
            &mut emit,
        );
        let error = plugin.run_command(&mut view, "cap", bad).unwrap_err();
        assert!(error.contains("hans.exec"), "{bad}: {error}");
    }
}

const ENQUEUE_CAS: &str = r#"// hans-plugin: {"name":"rounds","version":"1.0.0","apiVersion":"1","capabilities":["commands","sessionState","turnHook","sandboxExec","emit"],"entries":["command","afterTurn"]}
function afterTurn(ctx) {}
function command(args, ctx) {
  const stamped = hans.state.loadStamped();
  if (!stamped) {
    hans.note(JSON.stringify({ next: null, reason: "no state" }));
    return;
  }
  if (args === "slow") {
    hans.exec("sleep 0.5");
  }
  const next = hans.enqueueIfCurrent(
    "round " + (stamped.state.rounds + 1),
    stamped.stamp,
    { rounds: stamped.state.rounds + 1 }
  );
  hans.note(JSON.stringify({ next: next }));
}
"#;

fn enqueue_cas_note(
    plugin: &Arc<PsychoPlugin>,
    store: &Arc<Store>,
    session: &crate::db::Session,
    args: &str,
) -> Value {
    let sandbox = sandbox();
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut view = PluginCommand::new(
            PluginSession::new(store, session, plugin.as_ref()),
            &sandbox,
            4,
            &mut emit,
        );
        plugin.run_command(&mut view, "rounds", args).unwrap();
    }
    let events = events.lock().unwrap();
    serde_json::from_str(events[0]["message"]["content"].as_str().unwrap()).unwrap()
}

#[test]
fn concurrent_continuations_enqueue_and_commit_once() {
    let (store, session) = store_with_session("enqueue-race");
    let plugin = load(ENQUEUE_CAS);
    crate::plugin_state::save(
        &store,
        "rounds",
        &session.id,
        "alice",
        &json!({"rounds": 0}),
    )
    .unwrap();

    let spawn = |delay: u64| {
        let (plugin, store, session) = (plugin.clone(), store.clone(), session.clone());
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(delay));
            enqueue_cas_note(&plugin, &store, &session, "slow")
        })
    };
    // Both commands load the same stamp before either can commit.
    let first = spawn(0);
    let second = spawn(100);
    let notes = [first.join().unwrap(), second.join().unwrap()];

    assert_eq!(
        store
            .list_pending_queue("alice", &session.id)
            .unwrap()
            .len(),
        1,
        "only the winning stamp keeps its queue entry"
    );
    let (state, _) = crate::plugin_state::load_stamped(&store, "rounds", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(state, json!({"rounds": 1}));
    let wins = notes.iter().filter(|note| !note["next"].is_null()).count();
    assert_eq!(wins, 1, "{notes:?}");
}

#[test]
fn a_continuation_racing_a_clear_or_pause_is_rolled_back() {
    for action in ["clear", "pause"] {
        let (store, session) = store_with_session(&format!("enqueue-vs-{action}"));
        let plugin = load(ENQUEUE_CAS);
        crate::plugin_state::save(
            &store,
            "rounds",
            &session.id,
            "alice",
            &json!({"rounds": 0, "status": "active"}),
        )
        .unwrap();
        let (thread_plugin, thread_store, thread_session) =
            (plugin.clone(), store.clone(), session.clone());
        let thread = std::thread::spawn(move || {
            enqueue_cas_note(&thread_plugin, &thread_store, &thread_session, "slow")
        });
        // The continuation has loaded its stamp and is sleeping in the sandbox.
        std::thread::sleep(std::time::Duration::from_millis(100));
        if action == "clear" {
            crate::plugin_state::clear(&store, "rounds", &session.id).unwrap();
        } else {
            crate::plugin_state::save(
                &store,
                "rounds",
                &session.id,
                "alice",
                &json!({"rounds": 0, "status": "paused"}),
            )
            .unwrap();
        }
        let note = thread.join().unwrap();
        assert!(note["next"].is_null(), "{action}: {note}");
        assert!(
            store
                .list_pending_queue("alice", &session.id)
                .unwrap()
                .is_empty(),
            "{action}: the queue insert rolls back with the stale CAS"
        );
    }
}
