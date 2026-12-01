//! Unit tests for `sandbox.rs`, split out to keep the module reviewable.

use super::*;

#[test]
fn workspace_paths_cannot_escape() {
    assert_eq!(
        resolve_in_workspace("notes/a.txt").unwrap(),
        PathBuf::from("/workspace/notes/a.txt")
    );
    assert_eq!(
        resolve_in_workspace("/workspace/a/../b").unwrap(),
        PathBuf::from("/workspace/b")
    );
    assert!(resolve_in_workspace("../etc/passwd").is_err());
    assert!(resolve_in_workspace("/etc/passwd").is_err());
    assert!(resolve_in_workspace("/workspace/../../etc").is_err());
}

#[test]
fn shell_quoting_handles_single_quotes() {
    assert_eq!(shell_quote("a'b"), "'a'\\''b'");
}
