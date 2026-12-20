//! Unit tests for the psychoscript plugin runtime (`psycho_plugin.rs`).

use super::*;
use crate::config::{SandboxConfig, SandboxRuntime};
use crate::config_plugins::{PluginEntryConfig, PluginsConfig};
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::plugins::Capability;
use crate::sandbox::Sandbox;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static TEMP_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hans-psycho-plugin-{name}-{}-{}-{}.sqlite",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn store_with_session(name: &str) -> (Arc<Store>, crate::db::Session) {
    let store =
        Arc::new(Store::open_with_crypto(&temp_path(name), Crypto::new([9u8; 32])).unwrap());
    let session = store.create_session("alice", "psycho plugin").unwrap();
    (store, session)
}

fn sandbox() -> Arc<Sandbox> {
    let base = std::env::temp_dir().join(format!(
        "hans-psycho-plugin-sandbox-{}-{}",
        std::process::id(),
        now_ms()
    ));
    Arc::new(
        Sandbox::create(
            SandboxConfig {
                runtime: SandboxRuntime::Local,
                data_dir: base,
                uid_base: 28_600,
                command_timeout_ms: 5_000,
                max_output_bytes: 16 * 1024,
                code_timeout_ms: 5_000,
                code_max_output_bytes: 64 * 1024,
                code_max_heap_bytes: 16 * 1024 * 1024,
                cgroup_root: None,
                cgroup_memory_max_bytes: None,
                cgroup_pids_max: None,
                allow_network: false,
                shared_folders: Vec::new(),
            },
            None,
            &mut |_| {},
        )
        .unwrap(),
    )
}

fn load(source: &str) -> Arc<PsychoPlugin> {
    load_one(source, "test", PluginLimits::default()).unwrap()
}

fn load_with_limits(source: &str, limits: PluginLimits) -> Result<Arc<PsychoPlugin>, String> {
    load_one(source, "test", limits)
}

fn header(capabilities: &str, entries: &str, body: &str) -> String {
    format!(
        "// hans-plugin: {{\"name\":\"p\",\"version\":\"1.0.0\",\"apiVersion\":\"1\",\"capabilities\":[{capabilities}],\"entries\":[{entries}]}}\n{body}"
    )
}

#[test]
fn embedded_example_exercises_every_capability() {
    let (store, session) = store_with_session("embedded");
    let loaded = load_all(None, PluginLimits::default()).unwrap();
    assert_eq!(loaded.len(), 1);
    let plugin = loaded[0].as_ref();
    for capability in [
        Capability::Commands,
        Capability::SessionState,
        Capability::PromptSection,
        Capability::TurnHook,
        Capability::Rpc,
        Capability::SandboxExec,
        Capability::Audit,
        Capability::Emit,
        Capability::SessionView,
    ] {
        assert!(
            plugin.manifest().supports(capability),
            "example must declare {}",
            capability.as_str()
        );
    }
    assert_eq!(plugin.commands().len(), 1);
    assert_eq!(plugin.commands()[0].name, "example");

    let sandbox = sandbox();
    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, plugin),
            &sandbox,
            &mut emit,
        );
        plugin
            .run_command(&mut view, "example", "exec echo hi")
            .unwrap();
    }
    let state = crate::plugin_state::load(&store, "example", &session.id)
        .unwrap()
        .expect("command saved state");
    assert_eq!(state["count"], 1);
    assert_eq!(state["last"], "exec echo hi");
    {
        let events = events.lock().unwrap();
        assert!(
            events.iter().any(|event| event["type"] == "note"),
            "hans.note reaches the stream"
        );
        assert!(
            events.iter().any(|event| event["type"] == "plugin"
                && event["plugin"] == "example"
                && event["frame"]["type"] == "example"),
            "hans.emit is namespaced"
        );
    }
    let audits: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_log
              WHERE action = 'plugin.example.command' AND username = 'alice'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audits, 1);

    let prompt = {
        let view = PluginSession::new(&store, &session, plugin);
        plugin.prompt_section(&view).unwrap().expect("section")
    };
    assert_eq!(prompt.label, "example");
    assert!(prompt.text.contains("1 command"), "{}", prompt.text);

    let rpc = {
        let view = PluginSession::new(&store, &session, plugin);
        plugin.rpc(&view, "get", &json!({})).unwrap()
    };
    assert_eq!(rpc["state"]["count"], 1);
    assert_eq!(rpc["agent"], session.agent);

    let view = {
        let view = PluginSession::new(&store, &session, plugin);
        plugin.session_view(&view).unwrap().expect("session view")
    };
    assert_eq!(view.0, "example");
    assert_eq!(view.1["state"]["count"], 1);

    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin),
            &sandbox,
            &mut emit,
            10,
        );
        plugin.after_turn(&mut turn).unwrap();
    }
    let state = crate::plugin_state::load(&store, "example", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(state["turns"], 1);

    assert!(!plugin.pins_session(&json!({"pin": false})));
    assert!(plugin.pins_session(&json!({"pin": true})));
    assert!(!plugin.pins_session(&Value::Null));
}

const NARROW: &str = r#"// hans-plugin: {"name":"narrow","version":"1.0.0","apiVersion":"1","capabilities":["commands","emit"],"entries":["command"]}
function command(args, ctx) {
  hans.emit({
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
            &mut emit,
        );
        plugin.run_command(&mut view, "narrow", "").unwrap();
    }
    let events = events.lock().unwrap();
    let frame = &events[0]["frame"];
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

const SPIN: &str = r#"// hans-plugin: {"name":"spin","version":"1.0.0","apiVersion":"1","capabilities":["turnHook"],"entries":["afterTurn"]}
function afterTurn(ctx) { while (true) {} }
"#;

#[test]
fn runaway_hook_hits_the_timeout_and_the_turn_keeps_going() {
    let (store, session) = store_with_session("spin");
    let limits = PluginLimits {
        timeout_ms: 50,
        ..PluginLimits::default()
    };
    let plugin = load_with_limits(SPIN, limits).unwrap();
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
            10,
        );
        let error = plugin.after_turn(&mut turn).unwrap_err();
        assert!(error.contains("TimeoutExceeded"), "{error}");
    }

    // Through the registry the failure is a note, never a failed turn.
    let mut config = PluginsConfig::default();
    config.entries.insert(
        "spin".to_string(),
        PluginEntryConfig {
            enabled: Some(true),
        },
    );
    let registry = crate::plugins::Plugins::from_plugins(
        vec![plugin as Arc<dyn crate::plugins::SessionPlugin>],
        &config,
    )
    .unwrap();
    let notes = registry.after_turn(&store, &sandbox, &session, &mut emit, 10);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("TimeoutExceeded"), "{}", notes[0]);
}

const BIG_RESULT: &str = r#"// hans-plugin: {"name":"big","version":"1.0.0","apiVersion":"1","capabilities":["rpc"],"entries":["rpc"]}
function rpc(method, params) { return "x".repeat(10000); }
"#;

#[test]
fn an_oversized_result_is_an_error_not_a_silent_cut() {
    let (store, session) = store_with_session("big");
    let limits = PluginLimits {
        max_output_bytes: 1024,
        ..PluginLimits::default()
    };
    let plugin = load_with_limits(BIG_RESULT, limits).unwrap();
    let view = PluginSession::new(&store, &session, plugin.as_ref());
    let error = plugin.rpc(&view, "get", &json!({})).unwrap_err();
    assert!(error.contains("exceeded"), "{error}");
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
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
        );
        plugin.run_command(&mut view, "effects", "").unwrap();
    }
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

#[test]
fn disabled_plugin_is_inert() {
    let loaded = load_all(None, PluginLimits::default()).unwrap();
    let mut config = PluginsConfig::default();
    config.entries.insert(
        "example".to_string(),
        PluginEntryConfig {
            enabled: Some(false),
        },
    );
    let registry = crate::plugins::Plugins::from_plugins(loaded, &config).unwrap();
    assert!(!registry.enabled("example"));
    assert!(registry.active("example").is_none());
    assert!(registry.commands().is_empty());
    let (store, session) = store_with_session("disabled");
    assert!(registry.prompt_sections(&store, &session).is_empty());
}

#[test]
fn operator_directory_adds_plugins_and_enforces_the_file_stem() {
    let dir = std::env::temp_dir().join(format!(
        "hans-psycho-plugins-dir-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = header("\"commands\"", "\"command\"", "function command() {}")
        .replace("\"name\":\"p\"", "\"name\":\"extra\"");
    std::fs::write(dir.join("extra.ps"), &source).unwrap();
    let loaded = load_all(Some(&dir), PluginLimits::default()).unwrap();
    assert_eq!(loaded.len(), 2, "embedded example plus the operator plugin");
    assert!(loaded
        .iter()
        .any(|plugin| plugin.manifest().name == "extra"));

    // The file stem must equal the manifest name: no silent renaming.
    std::fs::write(dir.join("renamed.ps"), &source).unwrap();
    assert!(load_all(Some(&dir), PluginLimits::default()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_manifests_and_entries_are_rejected() {
    let cases: [(&str, String); 11] = [
        ("missing header", "function command() {}".to_string()),
        (
            "invalid json",
            "// hans-plugin: {not json}\nfunction command() {}".to_string(),
        ),
        (
            "newer api version",
            header("[]", "[]", "").replace("\"apiVersion\":\"1\"", "\"apiVersion\":\"2\""),
        ),
        (
            "bad name",
            header("[]", "[]", "").replace("\"name\":\"p\"", "\"name\":\"bad name\""),
        ),
        ("unknown capability", header("\"network\"", "[]", "")),
        (
            "duplicate capability",
            header(
                "\"commands\",\"commands\"",
                "\"command\"",
                "function command() {}",
            ),
        ),
        (
            "entry without capability",
            header("[]", "\"command\"", "function command() {}"),
        ),
        ("capability without entry", header("\"commands\"", "[]", "")),
        ("unknown entry", header("[]", "\"explode\"", "")),
        (
            "duplicate entry",
            header(
                "\"commands\"",
                "\"command\",\"command\"",
                "function command() {}",
            ),
        ),
        (
            "session view without rpc",
            header("\"sessionView\"", "[]", ""),
        ),
    ];
    for (label, source) in cases {
        assert!(
            load_with_limits(&source, PluginLimits::default()).is_err(),
            "{label} must be rejected"
        );
    }

    // An entry the source does not define fails the probe.
    let missing = header("\"commands\"", "\"command\"", "function other() {}");
    assert!(load_with_limits(&missing, PluginLimits::default()).is_err());
}

const BAD_RESULTS: &str = r#"// hans-plugin: {"name":"bad","version":"1.0.0","apiVersion":"1","capabilities":["commands","promptSection","turnHook"],"entries":["command","promptSection","afterTurn"]}
function command(args, ctx) { return 1; }
function promptSection(state) { return 5; }
function afterTurn(ctx) { return "not null"; }
"#;

#[test]
fn malformed_entry_results_are_rejected() {
    let (store, session) = store_with_session("bad-results");
    let plugin = load(BAD_RESULTS);
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;

    let view = PluginSession::new(&store, &session, plugin.as_ref());
    assert!(plugin.prompt_section(&view).is_err());

    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
            10,
        );
        assert!(plugin.after_turn(&mut turn).is_err());
    }
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, plugin.as_ref()),
            &sandbox,
            &mut emit,
        );
        assert!(plugin.run_command(&mut view, "bad", "").is_err());
    }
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
