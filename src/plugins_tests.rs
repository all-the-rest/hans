//! Unit tests for the plugin API (`plugins.rs`).

use super::*;
use crate::commands::{CommandContext, CommandSpec};
use crate::config::{SandboxConfig, SandboxRuntime};
use crate::config_plugins::{PluginEntryConfig, PluginsConfig};
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use crate::sandbox::Sandbox;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static TEMP_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hans-plugins-{name}-{}-{}-{}.sqlite",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn store_with_session(name: &str) -> (Arc<Store>, crate::db::Session) {
    let store =
        Arc::new(Store::open_with_crypto(&temp_path(name), Crypto::new([5u8; 32])).unwrap());
    let session = store.create_session("alice", "plugin api").unwrap();
    (store, session)
}

fn sandbox() -> Arc<Sandbox> {
    let base = std::env::temp_dir().join(format!(
        "hans-plugins-sandbox-{}-{}",
        std::process::id(),
        now_ms()
    ));
    Arc::new(
        Sandbox::create(
            SandboxConfig {
                runtime: SandboxRuntime::Local,
                data_dir: base,
                uid_base: 28_500,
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

fn noop(_ctx: &mut CommandContext<'_>, _args: &str) -> Result<(), String> {
    Ok(())
}

fn fake_commands() -> Vec<CommandSpec> {
    vec![CommandSpec {
        name: "fake".into(),
        usage: "fake".into(),
        summary: "a fake plugin command".into(),
        run: Some(noop),
    }]
}

struct Fake {
    manifest: PluginManifest,
    commands: Vec<CommandSpec>,
    prompt: Option<PromptSection>,
    rpc_result: Option<Value>,
    fail_turn: bool,
    fail_view: bool,
    turns: Mutex<Vec<String>>,
    pin: bool,
    pin_calls: AtomicUsize,
}

impl SessionPlugin for Fake {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn commands(&self) -> Vec<CommandSpec> {
        self.commands.clone()
    }

    fn prompt_section(
        &self,
        _session: &PluginSession<'_>,
    ) -> Result<Option<PromptSection>, String> {
        Ok(self.prompt.clone())
    }

    fn after_turn(&self, turn: &mut PluginTurn<'_>) -> Result<(), String> {
        self.turns
            .lock()
            .unwrap()
            .push(turn.session().name().to_string());
        turn.emit(&json!({"type": format!("{}.fake", turn.session().name())}))
            .unwrap();
        if self.fail_turn {
            return Err("boom\nwith control".to_string());
        }
        Ok(())
    }

    fn rpc(
        &self,
        _session: &PluginSession<'_>,
        method: &str,
        _params: &Value,
    ) -> Result<Value, String> {
        match (&self.rpc_result, method) {
            (Some(value), "get") => Ok(value.clone()),
            _ => Err("unknown rpc method".to_string()),
        }
    }

    fn pins_session(&self, _state: &Value) -> bool {
        self.pin_calls.fetch_add(1, Ordering::Relaxed);
        self.pin
    }

    fn session_view(
        &self,
        _session: &PluginSession<'_>,
    ) -> Result<Option<(String, Value)>, String> {
        if self.fail_view {
            return Err("corrupt plugin state".to_string());
        }
        Ok(self
            .rpc_result
            .clone()
            .map(|value| (self.manifest.name.clone(), value)))
    }
}

fn fake_arc(
    name: &str,
    capabilities: &[Capability],
    enabled_by_default: bool,
    setup: impl FnOnce(&mut Fake),
) -> Arc<Fake> {
    let mut fake = Fake {
        manifest: PluginManifest {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            api_version: PUBLIC_API_VERSION.to_string(),
            description: "test plugin".to_string(),
            capabilities: capabilities.to_vec(),
            enabled_by_default,
        },
        commands: fake_commands(),
        prompt: None,
        rpc_result: None,
        fail_turn: false,
        fail_view: false,
        turns: Mutex::new(Vec::new()),
        pin: false,
        pin_calls: AtomicUsize::new(0),
    };
    setup(&mut fake);
    Arc::new(fake)
}

fn fake_with(
    name: &str,
    capabilities: &[Capability],
    enabled_by_default: bool,
    setup: impl FnOnce(&mut Fake),
) -> Arc<dyn SessionPlugin> {
    fake_arc(name, capabilities, enabled_by_default, setup)
}

fn fake(name: &str, capabilities: &[Capability]) -> Arc<dyn SessionPlugin> {
    fake_with(name, capabilities, true, |_| {})
}

fn registry(fakes: Vec<Arc<dyn SessionPlugin>>, config: PluginsConfig) -> Plugins {
    Plugins::from_plugins(fakes, &config).unwrap()
}

fn configured(name: &str, enabled: bool) -> PluginsConfig {
    let mut config = PluginsConfig::default();
    config.entries.insert(
        name.to_string(),
        PluginEntryConfig {
            enabled: Some(enabled),
        },
    );
    config
}

#[test]
fn config_overrides_the_manifest_default_enablement() {
    let on = fake("on", &[]);
    let off = fake("off", &[]);
    let mut config = configured("on", false);
    config.entries.extend(configured("off", true).entries);
    let plugins = registry(vec![on, off], config);

    assert_eq!(plugins.all().count(), 2);
    assert!(!plugins.enabled("on"));
    assert!(plugins.enabled("off"));
    assert!(plugins.get("on").is_some(), "get is registry-wide");
    assert!(plugins.active("on").is_none(), "active is enabled-only");
    assert!(plugins.active("off").is_some());
}

#[test]
fn unknown_config_names_duplicates_and_bad_versions_are_rejected() {
    assert!(Plugins::from_plugins(vec![], &configured("ghost", true)).is_err());
    assert!(Plugins::from_plugins(
        vec![fake("same", &[]), fake("same", &[])],
        &PluginsConfig::default()
    )
    .is_err());

    let mut newer = fake_arc("newer", &[], true, |_| {});
    Arc::get_mut(&mut newer).unwrap().manifest.api_version = "2".to_string();
    let newer: Arc<dyn SessionPlugin> = newer;
    assert!(Plugins::from_plugins(vec![newer], &PluginsConfig::default()).is_err());

    let mut bad_name = fake_arc("bad name", &[], true, |_| {});
    Arc::get_mut(&mut bad_name).unwrap().manifest.name = "bad name".to_string();
    let bad_name: Arc<dyn SessionPlugin> = bad_name;
    assert!(Plugins::from_plugins(vec![bad_name], &PluginsConfig::default()).is_err());
}

#[test]
fn capabilities_gate_every_hook() {
    let narrow = fake("narrow", &[Capability::SessionState]);
    let plugins = registry(vec![narrow], PluginsConfig::default());

    assert!(plugins.commands().is_empty());
    assert!(plugins.command("fake").is_none());
    let (store, session) = store_with_session("gates");
    assert!(plugins.prompt_sections(&store, &session).is_empty());
    let sandbox = sandbox();
    let note_events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        note_events.lock().unwrap().push(event.clone());
        true
    };
    let notes = plugins.after_turn(&store, &sandbox, &session, &mut emit, 10, None);
    assert!(notes.is_empty());
    assert!(note_events.lock().unwrap().is_empty());
    assert!(plugins
        .rpc(&store, &session, "narrow", "get", &json!({}))
        .is_err());
}

#[test]
fn full_capabilities_expose_commands_prompt_turn_rpc_and_view() {
    let wide = fake_with(
        "wide",
        &[
            Capability::Commands,
            Capability::SessionState,
            Capability::PromptSection,
            Capability::TurnHook,
            Capability::Rpc,
            Capability::SessionView,
            Capability::Emit,
        ],
        true,
        |fake| {
            fake.prompt = Some(PromptSection {
                label: "wide".to_string(),
                text: "plugin prompt".to_string(),
            });
            fake.rpc_result = Some(json!({"ok": true}));
        },
    );
    let plugins = registry(vec![wide], PluginsConfig::default());

    assert_eq!(plugins.commands().len(), 1);
    assert_eq!(plugins.command("fake").unwrap().name, "fake");
    let (store, session) = store_with_session("full");
    assert_eq!(
        plugins.prompt_sections(&store, &session),
        vec![PromptSection {
            label: "wide".to_string(),
            text: "plugin prompt".to_string()
        }]
    );

    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    let notes = plugins.after_turn(&store, &sandbox(), &session, &mut emit, 10, None);
    assert!(notes.is_empty());
    let events = events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0]["type"], "wide.fake",
        "frames stay in the namespace"
    );
    assert_eq!(events[0]["plugin"], "wide");

    assert_eq!(
        plugins
            .rpc(&store, &session, "wide", "get", &json!({}))
            .unwrap(),
        json!({"ok": true})
    );
    assert_eq!(
        plugins.session_view(&store, &session),
        vec![("wide".to_string(), json!({"ok": true}))]
    );
    // The named lookup is the pre-plugin `goal` compatibility projection for
    // shared readers; unknown or incapable names stay absent.
    assert_eq!(
        plugins.session_view_for(&store, &session, "wide"),
        Some(("wide".to_string(), json!({"ok": true})))
    );
    assert_eq!(plugins.session_view_for(&store, &session, "ghost"), None);
}

#[test]
fn session_view_failures_are_reported_per_field_instead_of_masked() {
    let (store, session) = store_with_session("view-errors");
    let bad_goal = fake_arc(
        "goal",
        &[Capability::SessionView, Capability::Rpc],
        true,
        |fake| {
            fake.fail_view = true;
        },
    );
    let bad_other = fake_arc(
        "other",
        &[Capability::SessionView, Capability::Rpc],
        true,
        |fake| {
            fake.fail_view = true;
        },
    );
    let plugins = registry(
        vec![bad_goal as Arc<dyn SessionPlugin>, bad_other],
        PluginsConfig::default(),
    );
    let (fields, errors) = plugins.session_view_with_errors(&store, &session);
    assert!(fields.is_empty());
    let names: Vec<&str> = errors.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["goal", "other"]);
    // The fail-soft view still drops them.
    assert!(plugins.session_view(&store, &session).is_empty());
}

#[test]
fn named_session_view_projection_stays_owner_scoped_by_capability() {
    let (store, session) = store_with_session("named-view");
    let with = fake_with("with", &[Capability::SessionView], true, |fake| {
        fake.rpc_result = Some(json!({"ok": true}));
    });
    let without = fake("without", &[]);
    let plugins = registry(vec![with, without], PluginsConfig::default());

    // The full view is owner-only; the named projection exists solely for
    // the `goal` compatibility field on shared sessions.
    assert_eq!(
        plugins.session_view(&store, &session),
        vec![("with".to_string(), json!({"ok": true}))]
    );
    assert_eq!(
        plugins.session_view_for(&store, &session, "with"),
        Some(("with".to_string(), json!({"ok": true})))
    );
    assert_eq!(plugins.session_view_for(&store, &session, "without"), None);
    assert_eq!(plugins.session_view_for(&store, &session, "missing"), None);
}

#[test]
fn after_turn_errors_become_sanitized_notes_and_disabled_plugins_stay_quiet() {
    let failing = fake_with(
        "failing",
        &[Capability::TurnHook, Capability::Emit],
        true,
        |fake| {
            fake.fail_turn = true;
        },
    );
    let disabled = fake_with("disabled", &[Capability::TurnHook], false, |_| {});
    let plugins = registry(vec![failing, disabled], PluginsConfig::default());
    let (store, session) = store_with_session("turn-errors");
    let mut emit = |_event: &Value| true;
    let notes = plugins.after_turn(&store, &sandbox(), &session, &mut emit, 10, None);
    assert_eq!(
        notes,
        vec!["Plugin 'failing' failed after the turn: boom with control"]
    );
}

#[test]
fn rpc_requires_enablement_and_the_rpc_capability() {
    let wide = fake_with("wide", &[Capability::Rpc], true, |fake| {
        fake.rpc_result = Some(json!({"ok": true}));
    });
    let (store, session) = store_with_session("rpc");
    let enabled = registry(vec![wide.clone()], PluginsConfig::default());
    assert_eq!(
        enabled
            .rpc(&store, &session, "wide", "get", &json!({}))
            .unwrap(),
        json!({"ok": true})
    );
    let disabled = registry(vec![wide], configured("wide", false));
    assert!(disabled
        .rpc(&store, &session, "wide", "get", &json!({}))
        .is_err());
    let no_rpc = registry(vec![fake("no-rpc", &[])], PluginsConfig::default());
    assert!(no_rpc
        .rpc(&store, &session, "no-rpc", "get", &json!({}))
        .is_err());
}

#[test]
fn state_and_audit_helpers_require_declared_capabilities_and_namespace_audit() {
    let without = fake("without", &[]);
    let (store, session) = store_with_session("capability-check");
    let view = PluginSession::new(&store, &session, without.as_ref());
    assert!(view.load().is_err());
    assert!(view.save(&json!({"n": 1})).is_err());
    assert!(view.clear().is_err());
    assert!(view.audit("plugin.test").is_err());

    let with = fake("with", &[Capability::SessionState, Capability::Audit]);
    let view = PluginSession::new(&store, &session, with.as_ref());
    assert_eq!(view.load().unwrap(), None);
    let stamp = view.save(&json!({"n": 1})).unwrap();
    assert_eq!(view.load().unwrap(), Some(json!({"n": 1})));
    assert!(view.save_if_current(&json!({"n": 2}), stamp).unwrap());
    view.audit("plugin.test").unwrap();
    view.clear().unwrap();
    assert_eq!(view.load().unwrap(), None);
    let audits: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'plugin.with.plugin.test'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audits, 1);
}

#[test]
fn plugin_command_dispatch_ignores_the_native_command_spec_run() {
    let wide = fake("wide", &[Capability::Commands]);
    let plugins = registry(vec![wide], PluginsConfig::default());
    let (store, session) = store_with_session("dispatch");
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    let mut ctx = CommandContext {
        store: &store,
        sandbox: &sandbox,
        session: &session,
        username: "alice",
        automation: None,
        plugins: Some(&plugins),
        queue_max_depth: 10,
        emit: &mut emit,
    };
    // The spec carries a native `run`, but plugin dispatch never calls it:
    // Plugins::run_command routes by plugin identity to run_command.
    assert!(plugins.command("fake").unwrap().run.is_some());
    let error = plugins.run_command(&mut ctx, "fake", "").unwrap_err();
    assert!(error.contains("not implemented"), "{error}");
}

#[test]
fn plugin_frames_stay_in_their_namespace_and_goal_stays_identical() {
    let own = json!({"type": "example", "n": 1});
    assert_eq!(
        crate::plugin_session::plugin_frame("example", &own).unwrap(),
        own,
        "the plugin's own type is passed through"
    );
    let sub =
        crate::plugin_session::plugin_frame("example", &json!({"type": "example.tick", "n": 1}))
            .unwrap();
    assert_eq!(
        sub,
        json!({"type": "example.tick", "plugin": "example", "n": 1}),
        "a namespaced subframe carries the host-injected plugin marker"
    );
    let spoof = crate::plugin_session::plugin_frame(
        "example",
        &json!({"type": "example.tick", "plugin": "goal"}),
    )
    .unwrap();
    assert_eq!(spoof["plugin"], "example", "the host marker wins");

    for bad in [
        json!({"type": "done"}),
        json!({"type": "compaction"}),
        json!({"type": "context_estimate"}),
        json!({"type": "compaction.completed"}),
        json!({"type": "text_delta"}),
        json!({"type": "reasoning_delta"}),
        json!({"type": "tool_args_delta"}),
        json!({"type": "ui"}),
        json!({"type": "subagent"}),
        json!({"type": "permission_asked"}),
        json!({"type": "session.created"}),
        json!({"type": "goal", "goal": {}}),
        json!({"type": "other.tick"}),
        json!({"no": "type"}),
        json!("not an object"),
    ] {
        assert!(
            crate::plugin_session::plugin_frame("example", &bad).is_err(),
            "must reject {bad}"
        );
    }

    // The goal plugin owns the reserved `goal` frame and keeps it identical.
    let goal = json!({"type": "goal", "goal": {"status": "active"}});
    assert_eq!(
        crate::plugin_session::plugin_frame("goal", &goal).unwrap(),
        goal
    );
    assert_eq!(
        crate::plugin_session::plugin_frame("goal", &json!({"type": "goal.sub"})).unwrap()
            ["plugin"],
        "goal"
    );
}

#[test]
fn manifest_names_cannot_take_reserved_core_frame_types() {
    for name in RESERVED_FRAME_TYPES
        .iter()
        .copied()
        .filter(|name| *name != "goal")
    {
        assert!(
            validate_manifest(&PluginManifest::new(name, "1")).is_err(),
            "{name} must be reserved"
        );
    }
    // A dotted name cannot borrow a reserved namespace either.
    for name in ["session.created", "goal.sub", "note.extra"] {
        assert!(
            validate_manifest(&PluginManifest::new(name, "1")).is_err(),
            "{name} must be reserved through its first segment"
        );
    }
    // `goal` is the one owner-approved reserved name (the goal mechanism).
    validate_manifest(&PluginManifest::new("goal", "1")).unwrap();
    validate_manifest(&PluginManifest::new("example", "1")).unwrap();
}

#[test]
fn dotted_plugin_names_cannot_overlap() {
    for names in [["foo", "foo.bar"], ["foo.bar", "foo"]] {
        assert!(
            Plugins::from_plugins(
                vec![fake(names[0], &[]), fake(names[1], &[])],
                &PluginsConfig::default()
            )
            .is_err(),
            "{names:?} share one frame namespace"
        );
    }
    // A shared prefix that is not a dotted segment is fine.
    Plugins::from_plugins(
        vec![fake("foo", &[]), fake("foobar", &[])],
        &PluginsConfig::default(),
    )
    .unwrap();
}

#[test]
fn disabled_plugin_state_pins_without_running_its_code() {
    let unpinned = fake_arc("unpinned", &[Capability::SessionState], true, |_| {});
    let enabled = registry(
        vec![unpinned.clone() as Arc<dyn SessionPlugin>],
        PluginsConfig::default(),
    );
    assert!(!enabled.pins_session("unpinned", &json!({})));
    assert_eq!(unpinned.pin_calls.load(Ordering::Relaxed), 1);
    assert!(enabled.pins_session("vanished", &json!({})));

    // A disabled plugin is never executed, so its state pins conservatively.
    let disabled = registry(
        vec![unpinned.clone() as Arc<dyn SessionPlugin>],
        configured("unpinned", false),
    );
    assert!(disabled.pins_session("unpinned", &json!({})));
    assert_eq!(
        unpinned.pin_calls.load(Ordering::Relaxed),
        1,
        "a disabled plugin's pinsSession is never run"
    );
}

#[test]
fn emit_helpers_require_the_emit_capability() {
    let (store, session) = store_with_session("emit-capability");
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;

    let without = fake("without", &[]);
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, without.as_ref()),
            &sandbox,
            10,
            &mut emit,
        );
        assert!(view.emit(&json!({"type": "without"})).is_err());
    }
    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, without.as_ref()),
            &sandbox,
            &mut emit,
            10,
        );
        assert!(turn.emit(&json!({"type": "without"})).is_err());
    }

    let with = fake("with", &[Capability::Emit]);
    {
        let mut view = PluginCommand::new(
            PluginSession::new(&store, &session, with.as_ref()),
            &sandbox,
            10,
            &mut emit,
        );
        assert!(view.emit(&json!({"type": "with"})).unwrap());
    }
    {
        let mut turn = PluginTurn::new(
            PluginSession::new(&store, &session, with.as_ref()),
            &sandbox,
            &mut emit,
            10,
        );
        assert!(turn.emit(&json!({"type": "with"})).unwrap());
    }
}

#[test]
fn unknown_plugin_state_pins_and_pinned_state_blocks_retention() {
    let pinned = fake_with("pinned", &[Capability::SessionState], true, |fake| {
        fake.pin = true
    });
    let plugins = registry(vec![pinned], PluginsConfig::default());
    assert!(plugins.pins_session("pinned", &json!({"active": true})));
    assert!(
        plugins.pins_session("vanished", &json!({})),
        "unknown plugin state fails closed"
    );
}
