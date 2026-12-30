use super::*;
use crate::config::load_config;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MARKER: &str = "MARKER-SECRET-4c1b9e";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
    path: PathBuf,
    value: Value,
    store: ConfigStore,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_private(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "hans-config-store-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hans.json");
    let value = json!({
        "secret": MARKER,
        "db": dir.join("hans.db"),
        "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
        "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes"), "uidBase": 41000},
        "provider": {"type": "fake", "script": []},
        "mcp": {"servers": [], "agents": {}, "timeoutMs": 10000},
        "toolGates": {"enabled": false}
    });
    write_private(&path, &value);
    let config = load_config(&path).unwrap();
    let store = ConfigStore::new(Arc::new(config));
    Fixture {
        dir,
        path,
        value,
        store,
    }
}

#[test]
fn invalid_file_keeps_last_valid_snapshot_and_never_returns_secrets() {
    let f = fixture();
    assert_eq!(f.store.generation(), 1);

    let mut changed = f.value.clone();
    changed["toolGates"]["enabled"] = json!(true);
    write_private(&f.path, &changed);
    let outcome = f.store.reload();
    assert_eq!(
        outcome,
        ReloadOutcome::Applied {
            generation: 2,
            changed_keys: vec!["toolGates".to_string()]
        }
    );
    assert!(f.store.config().tool_gates.enabled);
    assert_eq!(f.store.generation(), 2);

    std::fs::write(&f.path, "{ not json").unwrap();
    let outcome = f.store.reload();
    assert_eq!(
        outcome,
        ReloadOutcome::Invalid {
            reason: InvalidReason::Malformed
        }
    );
    assert_eq!(f.store.generation(), 2);
    assert!(!format!("{outcome:?}").contains(MARKER));

    let mut invalid = f.value.clone();
    invalid["toolGates"]["enabled"] = json!(true);
    invalid["secret"] = json!("too-short");
    write_private(&f.path, &invalid);
    assert_eq!(
        f.store.reload(),
        ReloadOutcome::Invalid {
            reason: InvalidReason::Invalid
        }
    );
    assert_eq!(f.store.generation(), 2);
    assert!(f.store.config().tool_gates.enabled);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        write_private(&f.path, &f.value);
        std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            f.store.reload(),
            ReloadOutcome::Invalid {
                reason: InvalidReason::Unavailable
            }
        );
        assert_eq!(f.store.generation(), 2);
    }
}

#[test]
fn restart_only_changes_are_rejected_without_swapping() {
    let f = fixture();
    let mut changed = f.value.clone();
    changed["port"] = json!(9999);
    changed["toolGates"]["enabled"] = json!(true);
    write_private(&f.path, &changed);

    let outcome = f.store.reload();
    assert_eq!(
        outcome,
        ReloadOutcome::RestartRequired {
            keys: vec!["port".to_string(), "toolGates".to_string()]
        }
    );
    assert_eq!(f.store.generation(), 1);
    assert!(!f.store.config().tool_gates.enabled);
    assert!(!format!("{outcome:?}").contains(MARKER));
}

#[test]
fn hot_changes_are_applied_and_unchanged_file_keeps_generation() {
    let f = fixture();
    let mut changed = f.value.clone();
    changed["toolGates"]["enabled"] = json!(true);
    write_private(&f.path, &changed);
    assert_eq!(
        f.store.reload(),
        ReloadOutcome::Applied {
            generation: 2,
            changed_keys: vec!["toolGates".to_string()]
        }
    );
    assert!(f.store.config().tool_gates.enabled);

    let mut changed = changed.clone();
    changed["mcp"]["timeoutMs"] = json!(20000);
    write_private(&f.path, &changed);
    assert_eq!(
        f.store.reload(),
        ReloadOutcome::Applied {
            generation: 3,
            changed_keys: vec!["mcp".to_string()]
        }
    );
    assert_eq!(f.store.config().mcp.timeout_ms, 20_000);

    assert_eq!(
        f.store.reload(),
        ReloadOutcome::Applied {
            generation: 3,
            changed_keys: Vec::new()
        }
    );
    assert_eq!(f.store.config().mcp.timeout_ms, 20_000);
}

#[test]
fn missing_baseline_demands_a_restart() {
    let f = fixture();
    let config = load_config(&f.path).unwrap();
    let store = ConfigStore::with_raw(Arc::new(config), Value::Null);
    let outcome = store.reload();
    match outcome {
        ReloadOutcome::RestartRequired { keys } => {
            assert!(keys.contains(&"mcp".to_string()), "{keys:?}");
            assert!(keys.contains(&"secret".to_string()), "{keys:?}");
        }
        other => panic!("expected restart-required, got {other:?}"),
    }
    assert_eq!(store.generation(), 1);
}

#[test]
fn summary_sanitizes_attacker_controlled_key_names() {
    let outcome = ReloadOutcome::RestartRequired {
        keys: vec!["port".to_string(), "evil\nkey".to_string()],
    };
    let (_, keys, label) = outcome.summary(3);
    assert_eq!(label, "restart-required");
    assert_eq!(keys, vec!["port".to_string(), "evil_key".to_string()]);
}

#[test]
fn summary_carries_only_generation_keys_and_outcome() {
    let applied = ReloadOutcome::Applied {
        generation: 7,
        changed_keys: vec!["mcp".to_string()],
    };
    let (generation, keys, outcome) = applied.summary(6);
    assert_eq!((generation, outcome), (7, "applied"));
    assert_eq!(keys, vec!["mcp".to_string()]);
    let invalid = ReloadOutcome::Invalid {
        reason: InvalidReason::Invalid,
    };
    let (generation, keys, outcome) = invalid.summary(7);
    assert_eq!((generation, outcome), (7, "invalid"));
    assert!(keys.is_empty());
    assert!(!format!("{:?}", invalid.detail()).contains(MARKER));
}

#[test]
fn operator_prompt_profile_only_changes_on_restart_and_removal_restores_default() {
    let f = fixture();
    let initial = f.store.config().agent.prompt_profile.fingerprint();
    let mut changed = f.value.clone();
    changed["agent"] = json!({"promptProfile":{"productName":"OpenChat","append":[{"id":"app","text":"Use concise answers."}]}});
    write_private(&f.path, &changed);
    assert_eq!(
        f.store.reload(),
        ReloadOutcome::RestartRequired {
            keys: vec!["agent".into()]
        }
    );
    assert_eq!(f.store.config().agent.prompt_profile.fingerprint(), initial);
    let restarted = load_config(&f.path).unwrap();
    assert_eq!(restarted.agent.prompt_profile.product_name(), "OpenChat");
    assert_ne!(restarted.agent.prompt_profile.fingerprint(), initial);
    changed["agent"]["promptProfile"]["append"][0]["id"] = json!("invalid id");
    write_private(&f.path, &changed);
    assert!(load_config(&f.path).is_err());
    assert_eq!(
        f.store.reload(),
        ReloadOutcome::Invalid {
            reason: InvalidReason::Invalid
        }
    );
    write_private(&f.path, &f.value);
    assert_eq!(
        load_config(&f.path)
            .unwrap()
            .agent
            .prompt_profile
            .fingerprint(),
        initial
    );
}
