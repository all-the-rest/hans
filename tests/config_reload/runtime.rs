//! Runtime-reconcile tests split from `config_reload.rs` (line budget).

use super::*;

#[test]
fn tool_gates_reload_keeps_unchanged_mcp_runtime_state() {
    let s = start("toggle");
    let provider_before = s.app.models.resolve(Some("m1")).unwrap().1;
    let info = s.app.mcp.set_enabled("echo", false).unwrap();
    assert!(info.disabled);
    assert!(s.app.mcp.server_info("echo").unwrap().disabled);

    let mut changed = s.value.clone();
    changed["toolGates"] = json!({"enabled": true, "timeoutSecs": 120, "rules": []});
    write(&s, &changed);
    let (status, body) = reload(&s, "alice", "alice-password");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["changedKeys"], json!(["toolGates"]));
    assert!(s.app.gates.config().enabled, "gate accepted the new config");
    assert!(
        s.app.mcp.server_info("echo").unwrap().disabled,
        "unchanged server kept its runtime toggle"
    );
    let provider_after = s.app.models.resolve(Some("m1")).unwrap().1;
    assert!(
        Arc::ptr_eq(&provider_before, &provider_after),
        "a toolGates-only reload must not rebuild providers or drop provider session state"
    );
    assert_clean(&body);
}
