//! Unit tests for the built-in plugin API (`plugins.rs`).

use super::*;
use crate::commands::{CommandContext, CommandSpec};
use crate::config::{SandboxConfig, SandboxRuntime};
use crate::config_plugins::{PluginEntryConfig, PluginsConfig};
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static TEMP_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hans-plugins-{name}-{}-{}-{}.sqlite",
        std::process::id(),
        now_ms(),
        TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn store_with_session(name: &str) -> (Store, crate::db::Session) {
    let store = Store::open_with_crypto(&temp_path(name), Crypto::new([5u8; 32])).unwrap();
    let session = store.create_session("alice", "plugin api").unwrap();
    (store, session)
}

fn sandbox() -> Sandbox {
    let base = std::env::temp_dir().join(format!(
        "hans-plugins-sandbox-{}-{}",
        std::process::id(),
        now_ms()
    ));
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
    .unwrap()
}

fn noop(_ctx: &mut CommandContext<'_>, _args: &str) -> Result<(), String> {
    Ok(())
}

static FAKE_COMMANDS: &[CommandSpec] = &[CommandSpec {
    name: "fake",
    usage: "fake",
    summary: "a fake plugin command",
    run: noop,
}];

struct Fake {
    manifest: &'static PluginManifest,
    commands: &'static [CommandSpec],
    prompt: Option<PromptSection>,
    rpc_result: Option<Value>,
    fail_turn: bool,
    turns: Mutex<Vec<String>>,
}

impl SessionPlugin for Fake {
    fn manifest(&self) -> &'static PluginManifest {
        self.manifest
    }

    fn commands(&self) -> &'static [CommandSpec] {
        self.commands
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
            .push(turn.session.name().to_string());
        turn.emit(&json!({"type": "fake", "plugin": turn.session.name()}));
        if self.fail_turn {
            return Err("boom".to_string());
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
}

fn fake_with(
    name: &'static str,
    capabilities: &'static [Capability],
    enabled_by_default: bool,
    setup: impl FnOnce(&mut Fake),
) -> &'static Fake {
    let manifest = Box::leak(Box::new(PluginManifest {
        name,
        version: "1.0.0",
        description: "test plugin",
        capabilities,
        enabled_by_default,
    }));
    let mut fake = Fake {
        manifest,
        commands: FAKE_COMMANDS,
        prompt: None,
        rpc_result: None,
        fail_turn: false,
        turns: Mutex::new(Vec::new()),
    };
    setup(&mut fake);
    Box::leak(Box::new(fake))
}

fn fake(name: &'static str, capabilities: &'static [Capability]) -> &'static Fake {
    fake_with(name, capabilities, true, |_| {})
}

fn registry(fakes: Vec<&'static dyn SessionPlugin>, config: PluginsConfig) -> Plugins {
    let builtins: &'static [&'static dyn SessionPlugin] = Box::leak(fakes.into_boxed_slice());
    Plugins::from_builtin(builtins, &config).unwrap()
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

    assert!(plugins.all().count() == 2);
    assert!(!plugins.enabled("on"));
    assert!(plugins.enabled("off"));
    assert!(plugins.get("on").is_some(), "get is registry-wide");
    assert!(plugins.active("on").is_none(), "active is enabled-only");
    assert!(plugins.active("off").is_some());
}

#[test]
fn unknown_config_names_are_rejected() {
    let builtins: &'static [&'static dyn SessionPlugin] = &[];
    assert!(Plugins::from_builtin(builtins, &configured("ghost", true)).is_err());
}

#[test]
fn capabilities_gate_every_hook() {
    let narrow = fake("narrow", &[Capability::SessionState]);
    let plugins = registry(vec![narrow], PluginsConfig::default());

    // Implemented methods are unreachable without the matching capability.
    assert!(plugins.commands().is_empty());
    assert!(plugins.command("fake").is_none());
    let (store, session) = store_with_session("gates");
    assert!(plugins
        .prompt_sections(&store, &session, "alice")
        .unwrap()
        .is_empty());
    let note_events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        note_events.lock().unwrap().push(event.clone());
        true
    };
    let notes = plugins.after_turn(&store, &sandbox(), &session, "alice", &mut emit);
    assert!(notes.is_empty());
    assert!(note_events.lock().unwrap().is_empty());
    assert!(plugins
        .rpc(&store, &session, "alice", "narrow", "get", &json!({}))
        .is_err());
}

#[test]
fn full_capabilities_expose_commands_prompt_turn_and_rpc() {
    let wide = fake_with(
        "wide",
        &[
            Capability::Commands,
            Capability::SessionState,
            Capability::PromptSection,
            Capability::TurnHook,
            Capability::Rpc,
        ],
        true,
        |fake| {
            fake.prompt = Some(PromptSection {
                label: "wide",
                text: "plugin prompt".to_string(),
            });
            fake.rpc_result = Some(json!({"ok": true}));
        },
    );
    let plugins = registry(vec![wide], PluginsConfig::default());

    assert_eq!(plugins.commands().len(), 1);
    assert_eq!(plugins.command("fake").unwrap().name, "fake");
    let (store, session) = store_with_session("full");
    let sections = plugins.prompt_sections(&store, &session, "alice").unwrap();
    assert_eq!(
        sections,
        vec![PromptSection {
            label: "wide",
            text: "plugin prompt".into()
        }]
    );

    let events = Mutex::new(Vec::new());
    let mut emit = |event: &Value| {
        events.lock().unwrap().push(event.clone());
        true
    };
    let notes = plugins.after_turn(&store, &sandbox(), &session, "alice", &mut emit);
    assert!(notes.is_empty());
    assert_eq!(wide.turns.lock().unwrap().as_slice(), ["wide"]);
    assert_eq!(events.lock().unwrap()[0]["plugin"], "wide");

    assert_eq!(
        plugins
            .rpc(&store, &session, "alice", "wide", "get", &json!({}))
            .unwrap(),
        json!({"ok": true})
    );
}

#[test]
fn after_turn_errors_become_notes_and_disabled_plugins_stay_quiet() {
    let failing = fake_with("failing", &[Capability::TurnHook], true, |fake| {
        fake.fail_turn = true;
    });
    let disabled = fake_with("disabled", &[Capability::TurnHook], false, |_| {});
    let plugins = registry(vec![failing, disabled], PluginsConfig::default());
    let (store, session) = store_with_session("turn-errors");
    let mut emit = |_event: &Value| true;
    let notes = plugins.after_turn(&store, &sandbox(), &session, "alice", &mut emit);
    assert_eq!(notes, vec!["Plugin 'failing' failed after the turn: boom"]);
    assert!(disabled.turns.lock().unwrap().is_empty());
}

#[test]
fn rpc_requires_enablement_and_the_rpc_capability() {
    let wide = fake_with("wide", &[Capability::Rpc], true, |fake| {
        fake.rpc_result = Some(json!({"ok": true}));
    });
    let (store, session) = store_with_session("rpc");
    let enabled = registry(vec![wide], PluginsConfig::default());
    assert_eq!(
        enabled
            .rpc(&store, &session, "alice", "wide", "get", &json!({}))
            .unwrap(),
        json!({"ok": true})
    );
    let disabled = registry(vec![wide], configured("wide", false));
    assert!(disabled
        .rpc(&store, &session, "alice", "wide", "get", &json!({}))
        .is_err());
    let no_rpc = registry(vec![fake("no-rpc", &[])], PluginsConfig::default());
    assert!(no_rpc
        .rpc(&store, &session, "alice", "no-rpc", "get", &json!({}))
        .is_err());
}

#[test]
fn state_and_audit_helpers_require_declared_capabilities() {
    let without = fake("without", &[]);
    let (store, session) = store_with_session("capability-check");
    let view = PluginSession::new(&store, &session, "alice", without);
    assert!(view.load().is_err());
    assert!(view.save(&json!({"n": 1})).is_err());
    assert!(view.clear().is_err());
    assert!(view.audit("plugin.test").is_err());

    let with = fake("with", &[Capability::SessionState, Capability::Audit]);
    let view = PluginSession::new(&store, &session, "alice", with);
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
            "SELECT COUNT(*) FROM audit_log WHERE action = 'plugin.test'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audits, 1);
}
