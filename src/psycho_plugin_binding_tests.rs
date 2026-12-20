//! Binding-surface tests for the psychoscript plugin host (read-only RPC,
//! absent globals, registry dispatch). A `#[path]` child of
//! `psycho_plugin_tests`.

use super::*;
use crate::plugins::Plugins;

const READ_ONLY_RPC: &str = r#"// hans-plugin: {"name":"readonly","version":"1.0.0","apiVersion":"1","capabilities":["sessionState","rpc","audit","emit","sandboxExec"],"entries":["rpc"]}
function rpc(method, params) {
  return {
    session: typeof hans.session,
    load: typeof hans.state.load,
    loadStamped: typeof hans.state.loadStamped,
    save: typeof hans.state.save,
    saveIfCurrent: typeof hans.state.saveIfCurrent,
    clear: typeof hans.state.clear,
    note: typeof hans.note,
    emit: typeof hans.emit,
    audit: typeof hans.audit,
    exec: typeof hans.exec,
    enqueue: typeof hans.enqueue
  };
}
"#;

#[test]
fn rpc_get_gets_a_read_only_binding_set() {
    let (store, session) = store_with_session("readonly");
    let plugin = load(READ_ONLY_RPC);
    let view = PluginSession::new(&store, &session, plugin.as_ref());
    let surface = plugin.rpc(&view, "get", &json!({})).unwrap();
    assert_eq!(surface["session"], "object");
    assert_eq!(surface["load"], "function");
    assert_eq!(surface["loadStamped"], "function");
    for absent in [
        "save",
        "saveIfCurrent",
        "clear",
        "note",
        "emit",
        "audit",
        "exec",
        "enqueue",
    ] {
        assert_eq!(
            surface[absent], "undefined",
            "{absent} must not exist in the get RPC"
        );
    }
}

const PROMPT_EMIT: &str = r#"// hans-plugin: {"name":"promptemit","version":"1.0.0","apiVersion":"1","capabilities":["promptSection","emit"],"entries":["promptSection"]}
function promptSection(state) {
  return "emit:" + typeof hans.emit + ",note:" + typeof hans.note;
}
"#;

#[test]
fn emit_is_absent_without_an_event_sink() {
    let (store, session) = store_with_session("prompt-emit");
    let plugin = load(PROMPT_EMIT);
    let view = PluginSession::new(&store, &session, plugin.as_ref());
    let section = plugin.prompt_section(&view).unwrap().unwrap();
    assert_eq!(section.text, "emit:undefined,note:function");
}

#[test]
fn plugin_commands_dispatch_through_the_registry() {
    let (store, session) = store_with_session("registry-command");
    let loaded = load_all(None, PluginLimits::default()).unwrap();
    let mut config = PluginsConfig::default();
    config.entries.insert(
        "example".to_string(),
        PluginEntryConfig {
            enabled: Some(true),
        },
    );
    let registry = Plugins::from_plugins(loaded, &config).unwrap();
    let sandbox = sandbox();
    let mut emit = |_event: &Value| true;
    let mut ctx = crate::commands::CommandContext {
        store: &store,
        sandbox: &sandbox,
        session: &session,
        username: "alice",
        automation: None,
        plugins: Some(&registry),
        queue_max_depth: 10,
        emit: &mut emit,
    };
    registry.run_command(&mut ctx, "example", "hello").unwrap();
    let state = crate::plugin_state::load(&store, "example", &session.id)
        .unwrap()
        .unwrap();
    assert_eq!(state["last"], "hello");
}
