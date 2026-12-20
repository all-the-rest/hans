//! Unit tests for the psychoscript plugin runtime (`psycho_plugin.rs`).

use super::*;
use crate::config::{SandboxConfig, SandboxRuntime};
use crate::config_plugins::{PluginEntryConfig, PluginsConfig};
use crate::crypto::Crypto;
use crate::db::{now_ms, Store};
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
    let notes = registry.after_turn(&store, &sandbox, &session, &mut emit, 10, None);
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

#[test]
fn disabled_plugin_is_inert() {
    let loaded = load_all(None, PluginLimits::default()).unwrap();
    let mut config = PluginsConfig::default();
    for name in ["example", "goal"] {
        config.entries.insert(
            name.to_string(),
            PluginEntryConfig {
                enabled: Some(false),
            },
        );
    }
    let registry = crate::plugins::Plugins::from_plugins(loaded, &config).unwrap();
    assert!(!registry.enabled("example"));
    assert!(registry.active("example").is_none());
    assert!(!registry.enabled("goal"));
    assert!(registry.commands().is_empty());
    let (store, session) = store_with_session("disabled");
    assert!(registry.prompt_sections(&store, &session).is_empty());
}

#[test]
fn a_disabled_plugin_never_runs_its_top_level_code() {
    let dir = std::env::temp_dir().join(format!(
        "hans-psycho-disabled-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = r#"// hans-plugin: {"name":"boom","version":"1.0.0","apiVersion":"1","capabilities":["commands"],"entries":["command"]}
throw new Error("top-level ran");
function command() { return null; }
"#;
    std::fs::write(dir.join("boom.ps"), source).unwrap();
    let mut config = PluginsConfig {
        directory: Some(dir.clone()),
        ..PluginsConfig::default()
    };
    config.entries.insert(
        "boom".to_string(),
        PluginEntryConfig {
            enabled: Some(false),
        },
    );
    // Parsed and validated, but never compiled or probed.
    let registry = crate::plugins::Plugins::from_config(&config).unwrap();
    assert!(!registry.enabled("boom"));
    assert!(registry.active("boom").is_none());

    // Enabled, the same source fails at probe: proof the check is real.
    config.entries.insert(
        "boom".to_string(),
        PluginEntryConfig {
            enabled: Some(true),
        },
    );
    let error = crate::plugins::Plugins::from_config(&config).err().unwrap();
    assert!(error.contains("top-level ran"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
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
    assert_eq!(
        loaded.len(),
        3,
        "embedded goal and example plus the operator plugin"
    );
    assert!(loaded
        .iter()
        .any(|plugin| plugin.manifest().name == "extra"));

    // The file stem must equal the manifest name: no silent renaming. Remove
    // the valid file first so the stem mismatch is the only error left.
    std::fs::remove_file(dir.join("extra.ps")).unwrap();
    std::fs::write(dir.join("renamed.ps"), &source).unwrap();
    assert!(load_all(Some(&dir), PluginLimits::default()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_goal_name_belongs_to_the_embedded_goal_plugin_only() {
    let dir = std::env::temp_dir().join(format!(
        "hans-psycho-plugins-goal-dir-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Same manifest name, different source: never a second goal plugin.
    let mut source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/plugins/goal.ps")).unwrap();
    source.push_str("\n// operator copy\n");
    std::fs::write(dir.join("goal.ps"), &source).unwrap();
    let Err(error) = load_all(Some(&dir), PluginLimits::default()) else {
        panic!("an operator copy of the embedded goal plugin must be rejected");
    };
    assert!(
        error.contains("reserved for the embedded goal plugin"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_nonembedded_goal_plugin_is_rejected_before_compilation() {
    // Not valid psychoscript: the reserved-name check must fire before any
    // compile or probe, without relying on an embedded goal entry.
    let source = r#"// hans-plugin: {"name":"goal","version":"1.0.0","apiVersion":"1","capabilities":["commands"],"entries":["command"]}
this is not valid psychoscript !!!
"#;
    let error = load_one(source, "operator:goal.ps", PluginLimits::default())
        .err()
        .unwrap();
    assert!(
        error.contains("reserved for the embedded goal plugin"),
        "{error}"
    );
}

#[test]
fn a_directory_source_identical_to_an_embedded_one_is_skipped() {
    // HANS_DB=./x.db puts the operator directory at the repository's own
    // plugins/: the embedded example must not load a second time.
    let dir = std::env::temp_dir().join(format!(
        "hans-psycho-plugins-embedded-dir-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/plugins/example.ps"))
            .unwrap();
    std::fs::write(dir.join("example.ps"), &source).unwrap();
    let loaded = load_all(Some(&dir), PluginLimits::default()).unwrap();
    assert_eq!(
        loaded.len(),
        2,
        "the identical directory copy is skipped: embedded goal and example"
    );
    assert!(loaded
        .iter()
        .any(|plugin| plugin.manifest().name == "example"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_manifests_and_entries_are_rejected() {
    let cases: [(&str, String); 12] = [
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
        (
            "reserved core frame name",
            header("[]", "[]", "").replace("\"name\":\"p\"", "\"name\":\"done\""),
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
            10,
            &mut emit,
        );
        assert!(plugin.run_command(&mut view, "bad", "").is_err());
    }
}

#[path = "psycho_plugin_goal_tests.rs"]
mod goal_tests;

#[path = "psycho_plugin_host_tests.rs"]
mod host_tests;

#[path = "psycho_plugin_binding_tests.rs"]
mod binding_tests;
