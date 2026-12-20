//! Behaviour tests for the shipped goal plugin (`plugins/goal.ps`) through
//! the public plugin API. A `#[path]` child of `psycho_plugin_tests`.

use super::*;
use serde_json::Value;

fn goal_plugin() -> Arc<PsychoPlugin> {
    load_one(
        include_str!("../plugins/goal.ps"),
        "embedded:goal",
        PluginLimits::default(),
    )
    .unwrap()
}

fn run_command_with_depth(
    plugin: &PsychoPlugin,
    store: &Arc<Store>,
    sandbox: &Arc<Sandbox>,
    session: &crate::db::Session,
    args: &str,
    queue_max_depth: u32,
) -> Vec<Value> {
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut view = PluginCommand::new(
            PluginSession::new(store, session, plugin),
            sandbox,
            queue_max_depth,
            &mut emit,
        );
        plugin.run_command(&mut view, "goal", args).unwrap();
    }
    let events = events.lock().unwrap().clone();
    events
}

fn run_command(
    plugin: &PsychoPlugin,
    store: &Arc<Store>,
    sandbox: &Arc<Sandbox>,
    session: &crate::db::Session,
    args: &str,
) -> Vec<Value> {
    run_command_with_depth(plugin, store, sandbox, session, args, 10)
}

fn note_text(events: &[Value]) -> String {
    events
        .iter()
        .filter_map(|event| event["message"]["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn goal_event(events: &[Value]) -> Value {
    events
        .iter()
        .find(|event| event["type"] == "goal")
        .map(|event| event["goal"].clone())
        .expect("goal event")
}

fn state(store: &Arc<Store>, session: &crate::db::Session) -> Option<Value> {
    crate::plugin_state::load(store, "goal", &session.id).unwrap()
}

fn prompt(
    plugin: &PsychoPlugin,
    store: &Arc<Store>,
    session: &crate::db::Session,
) -> Option<String> {
    plugin
        .prompt_section(&PluginSession::new(store, session, plugin))
        .unwrap()
        .map(|section| section.text)
}

#[test]
fn command_lifecycle_keeps_the_client_contract_and_durable_state() {
    let (store, session) = store_with_session("goal-lifecycle");
    let sandbox = sandbox();
    let plugin = goal_plugin();

    let events = run_command(&plugin, &store, &sandbox, &session, "ship it");
    let goal = goal_event(&events);
    assert_eq!(goal["text"], "ship it");
    assert_eq!(goal["status"], "active");
    assert_eq!(goal["verify"], Value::Null);
    assert_eq!(goal["lastCheck"], Value::Null);
    assert!(goal["updatedAt"].as_i64().unwrap() > 0);
    assert!(
        goal.get("rounds").is_none() && goal.get("verdict").is_none(),
        "internal fields stay out of the client view: {goal}"
    );
    let stored = state(&store, &session).unwrap();
    assert_eq!(stored["rounds"], 0);
    assert_eq!(stored["maxRounds"], 50);
    assert!(
        stored.get("updatedAt").is_none(),
        "the row stamp is the client timestamp, not state"
    );

    // The get RPC returns exactly the client view.
    let view = plugin
        .rpc(
            &PluginSession::new(&store, &session, plugin.as_ref()),
            "get",
            &json!({}),
        )
        .unwrap();
    assert_eq!(view, goal);

    // State changes are namespaced audit rows.
    let action: String = store
        .connection()
        .query_row(
            "SELECT action FROM audit_log WHERE action LIKE 'plugin.goal.%' ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(action, "plugin.goal.set");

    // A status query is a note, not a state change.
    let stamp = crate::plugin_state::load_stamped(&store, "goal", &session.id)
        .unwrap()
        .unwrap()
        .1;
    let events = run_command(&plugin, &store, &sandbox, &session, "status");
    assert!(events.iter().all(|event| event["type"] != "goal"));
    assert_eq!(
        crate::plugin_state::load_stamped(&store, "goal", &session.id)
            .unwrap()
            .unwrap()
            .1,
        stamp
    );

    let events = run_command(&plugin, &store, &sandbox, &session, "pause");
    assert_eq!(goal_event(&events)["status"], "paused");
    let events = run_command(&plugin, &store, &sandbox, &session, "pause");
    assert!(note_text(&events).contains("already paused"), "{events:?}");
    let events = run_command(&plugin, &store, &sandbox, &session, "resume");
    assert_eq!(goal_event(&events)["status"], "active");
    let events = run_command(&plugin, &store, &sandbox, &session, "resume");
    assert!(note_text(&events).contains("already active"), "{events:?}");

    let events = run_command(&plugin, &store, &sandbox, &session, "clear");
    assert_eq!(goal_event(&events), Value::Null);
    assert_eq!(state(&store, &session), None);

    // Every state change is audited under the plugin namespace.
    let actions: Vec<String> = {
        let conn = store.connection();
        let mut statement = conn
            .prepare("SELECT action FROM audit_log WHERE action LIKE 'plugin.goal.%' ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    for expected in ["set", "pause", "resume", "clear"] {
        assert!(
            actions
                .iter()
                .any(|action| action == &format!("plugin.goal.{expected}")),
            "missing {expected} audit row: {actions:?}"
        );
    }
    assert_eq!(
        plugin
            .rpc(
                &PluginSession::new(&store, &session, plugin.as_ref()),
                "get",
                &json!({})
            )
            .unwrap(),
        Value::Null
    );
}

#[test]
fn an_objective_may_start_with_the_word_continue() {
    let (store, session) = store_with_session("goal-continue-text");
    let sandbox = sandbox();
    let plugin = goal_plugin();
    let events = run_command(
        &plugin,
        &store,
        &sandbox,
        &session,
        "continue implementing the parser",
    );
    let goal = goal_event(&events);
    assert_eq!(goal["text"], "continue implementing the parser");
    assert_eq!(goal["status"], "active");
    assert_eq!(state(&store, &session).unwrap()["rounds"], 0);
}

#[test]
fn verification_is_written_by_the_server_and_caps_its_output() {
    let (store, session) = store_with_session("goal-verify");
    let sandbox = sandbox();
    let plugin = goal_plugin();

    // No goal: verify is a note, not a state change.
    run_command(&plugin, &store, &sandbox, &session, "verify true");
    assert!(state(&store, &session).is_none());

    run_command(&plugin, &store, &sandbox, &session, "ship it");
    let events = run_command(&plugin, &store, &sandbox, &session, "verify true");
    let goal = goal_event(&events);
    assert_eq!(goal["verify"], "true");
    assert_eq!(goal["status"], "active");

    let events = run_command(&plugin, &store, &sandbox, &session, "verify");
    let goal = goal_event(&events);
    assert_eq!(goal["status"], "verified");
    assert_eq!(goal["lastCheck"]["ok"], true);
    assert_eq!(goal["lastCheck"]["code"], 0);
    assert_eq!(state(&store, &session).unwrap()["status"], "verified");

    // Replacing the objective keeps the owner's verification command.
    let events = run_command(&plugin, &store, &sandbox, &session, "new objective");
    let goal = goal_event(&events);
    assert_eq!(goal["verify"], "true");
    assert_eq!(goal["lastCheck"], Value::Null);
    assert_eq!(goal["status"], "active");

    // A failing check pauses, and the captured output stays at 4 KiB.
    run_command(
        &plugin,
        &store,
        &sandbox,
        &session,
        r#"verify head -c 20000 /dev/zero | tr '\0' x; exit 3"#,
    );
    let events = run_command(&plugin, &store, &sandbox, &session, "verify");
    let goal = goal_event(&events);
    assert_eq!(goal["status"], "paused");
    assert_eq!(goal["lastCheck"]["ok"], false);
    assert_eq!(goal["lastCheck"]["code"], 3);
    assert!(
        goal["lastCheck"]["output"].as_str().unwrap().len() <= 4096,
        "verification output is capped"
    );

    // stderr is part of the captured check output.
    run_command(
        &plugin,
        &store,
        &sandbox,
        &session,
        "verify echo out; echo err >&2",
    );
    let events = run_command(&plugin, &store, &sandbox, &session, "verify");
    let output = goal_event(&events)["lastCheck"]["output"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(output.contains("err"), "{output}");

    // Manual verification is audited too.
    let verify_audits: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'plugin.goal.verify'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(verify_audits >= 2, "{verify_audits}");

    // Removing the command clears the check surface.
    run_command(&plugin, &store, &sandbox, &session, "verify none");
    assert_eq!(state(&store, &session).unwrap()["verify"], Value::Null);
}

#[test]
fn prompt_section_follows_the_goal_status() {
    let (store, session) = store_with_session("goal-prompt");
    let sandbox = sandbox();
    let plugin = goal_plugin();

    assert_eq!(prompt(&plugin, &store, &session), None);
    run_command(&plugin, &store, &sandbox, &session, "ship the widget");
    let text = prompt(&plugin, &store, &session).unwrap();
    assert!(text.contains("ship the widget"), "{text}");
    assert!(text.contains("Session goal"), "{text}");

    run_command(&plugin, &store, &sandbox, &session, "pause");
    let text = prompt(&plugin, &store, &session).unwrap();
    assert!(text.contains("paused"), "{text}");

    run_command(&plugin, &store, &sandbox, &session, "resume");
    run_command(&plugin, &store, &sandbox, &session, "verify true");
    run_command(&plugin, &store, &sandbox, &session, "verify");
    let text = prompt(&plugin, &store, &session).unwrap();
    assert!(text.contains("verified as complete"), "{text}");
}

#[test]
fn retention_pin_follows_the_status() {
    let (store, session) = store_with_session("goal-pin");
    let sandbox = sandbox();
    let plugin = goal_plugin();

    assert!(!plugin.pins_session(&Value::Null));
    // Non-null, non-object state is not a goal shape: fail closed.
    for state in [json!("garbage"), json!(7), json!(true), json!({})] {
        assert!(plugin.pins_session(&state), "{state} must pin");
    }
    run_command(&plugin, &store, &sandbox, &session, "ship it");
    assert!(plugin.pins_session(&state(&store, &session).unwrap()));
    run_command(&plugin, &store, &sandbox, &session, "pause");
    assert!(plugin.pins_session(&state(&store, &session).unwrap()));
    run_command(&plugin, &store, &sandbox, &session, "verify true");
    run_command(&plugin, &store, &sandbox, &session, "verify");
    assert!(!plugin.pins_session(&state(&store, &session).unwrap()));
}

#[test]
fn a_slow_verification_never_undoes_a_pause() {
    let (store, session) = store_with_session("goal-cas");
    let sandbox = sandbox();
    let plugin = goal_plugin();
    run_command(&plugin, &store, &sandbox, &session, "race objective");
    run_command(&plugin, &store, &sandbox, &session, "verify sleep 2; true");

    let (thread_plugin, thread_store, thread_sandbox, thread_session) = (
        plugin.clone(),
        store.clone(),
        sandbox.clone(),
        session.clone(),
    );
    let check = std::thread::spawn(move || {
        run_command(
            &thread_plugin,
            &thread_store,
            &thread_sandbox,
            &thread_session,
            "verify",
        )
    });
    std::thread::sleep(std::time::Duration::from_millis(400));
    let paused = run_command(&plugin, &store, &sandbox, &session, "pause");
    assert_eq!(goal_event(&paused)["status"], "paused");

    let check_events = check.join().unwrap();
    assert_eq!(state(&store, &session).unwrap()["status"], "paused");
    assert!(
        check_events.iter().all(|event| event["type"] != "goal"),
        "the stale check must not publish a goal: {check_events:?}"
    );
    assert!(
        check_events.iter().any(|event| event["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("not applied")),
        "{check_events:?}"
    );
}

#[test]
fn a_slow_verification_never_resurrects_a_cleared_goal() {
    let (store, session) = store_with_session("goal-clear-race");
    let sandbox = sandbox();
    let plugin = goal_plugin();
    run_command(&plugin, &store, &sandbox, &session, "race objective");
    run_command(&plugin, &store, &sandbox, &session, "verify sleep 2; true");
    let (thread_plugin, thread_store, thread_sandbox, thread_session) = (
        plugin.clone(),
        store.clone(),
        sandbox.clone(),
        session.clone(),
    );
    let check = std::thread::spawn(move || {
        run_command(
            &thread_plugin,
            &thread_store,
            &thread_sandbox,
            &thread_session,
            "verify",
        )
    });
    std::thread::sleep(std::time::Duration::from_millis(400));
    run_command(&plugin, &store, &sandbox, &session, "clear");
    let check_events = check.join().unwrap();
    assert_eq!(state(&store, &session), None);
    assert!(
        check_events.iter().all(|event| event["type"] != "goal"),
        "the stale check must not publish a goal: {check_events:?}"
    );
    assert!(
        check_events.iter().any(|event| event["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("not applied")),
        "{check_events:?}"
    );
}

#[test]
fn continue_rounds_are_bounded_and_a_full_queue_does_not_consume_one() {
    let (store, session) = store_with_session("goal-rounds");
    let sandbox = sandbox();
    let plugin = goal_plugin();
    crate::plugin_state::save(
        &store,
        "goal",
        &session.id,
        "alice",
        &json!({
            "text": "keep going", "status": "active", "verify": null,
            "lastCheck": null, "rounds": 0, "maxRounds": 2
        }),
    )
    .unwrap();
    let queue_len = || {
        store
            .list_pending_queue("alice", &session.id)
            .unwrap()
            .len()
    };

    // A full queue rejects the enqueue: the round is not persisted.
    let events = run_command_with_depth(&plugin, &store, &sandbox, &session, "continue", 0);
    assert_eq!(state(&store, &session).unwrap()["rounds"], 0);
    assert!(note_text(&events).contains("not queued"), "{events:?}");
    assert_eq!(queue_len(), 0);

    run_command(&plugin, &store, &sandbox, &session, "continue");
    assert_eq!(state(&store, &session).unwrap()["rounds"], 1);
    assert_eq!(queue_len(), 1);
    run_command(&plugin, &store, &sandbox, &session, "continue");
    assert_eq!(state(&store, &session).unwrap()["rounds"], 2);

    let events = run_command(&plugin, &store, &sandbox, &session, "continue");
    assert_eq!(state(&store, &session).unwrap()["status"], "paused");
    assert_eq!(goal_event(&events)["status"], "paused");
    assert_eq!(queue_len(), 2, "the cap pauses instead of enqueueing");

    // Resume after the cap starts a fresh budget instead of pausing again.
    let events = run_command(&plugin, &store, &sandbox, &session, "resume");
    assert_eq!(goal_event(&events)["status"], "active");
    assert_eq!(state(&store, &session).unwrap()["rounds"], 0);
    run_command(&plugin, &store, &sandbox, &session, "continue");
    assert_eq!(state(&store, &session).unwrap()["rounds"], 1);
    assert_eq!(queue_len(), 3);
}

#[test]
fn automatic_verification_runs_even_at_the_continuation_cap() {
    let (store, session) = store_with_session("goal-auto-cap");
    let sandbox = sandbox();
    let plugin = goal_plugin();
    crate::plugin_state::save(
        &store,
        "goal",
        &session.id,
        "alice",
        &json!({
            "text": "check me", "status": "active", "verify": "true",
            "lastCheck": null, "rounds": 1, "maxRounds": 1
        }),
    )
    .unwrap();
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
            10,
        );
        plugin.after_turn(&mut turn).unwrap();
    }
    let goal = state(&store, &session).unwrap();
    // ADR §35: a successful turn always checks an active goal with a verify
    // command, whatever the synthetic continuation budget says.
    assert_eq!(goal["status"], "verified");
    assert_eq!(goal["lastCheck"]["ok"], true);
    assert_eq!(
        goal["rounds"], 1,
        "mandatory verification does not consume continuation rounds"
    );
}

#[test]
fn session_view_field_is_present_and_null_without_a_goal() {
    let (store, session) = store_with_session("goal-view");
    let plugin = goal_plugin();
    assert_eq!(
        plugin
            .session_view(&PluginSession::new(&store, &session, plugin.as_ref()))
            .unwrap(),
        Some(("goal".to_string(), Value::Null))
    );
}
