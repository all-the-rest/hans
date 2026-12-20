use super::*;
use crate::browser_paths::remove_browser_tree_in_base;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-profile-dirs-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn walk_errno_classification_pins_retryable_and_permanent_errors() {
    for errno in [libc::EMFILE, libc::ENFILE, libc::EIO] {
        let error = WalkError::from_io("root open", std::io::Error::from_raw_os_error(errno));
        assert!(error.is_transient(), "errno {errno} must be retryable");
    }
    for errno in [libc::EACCES, libc::ENOTDIR, libc::ELOOP] {
        let error = WalkError::from_io("root open", std::io::Error::from_raw_os_error(errno));
        assert!(!error.is_transient(), "errno {errno} must not be retried");
    }
    assert!(!WalkError::permanent("depth cap").is_transient());
}

#[test]
fn walk_and_removal_share_the_root_depth() {
    let base = temp_dir("walk-removal-aligned");
    let mut deep = base.join("browser");
    for _ in 0..BROWSER_TREE_MAX_DEPTH {
        deep = deep.join("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("leaf"), b"x").unwrap();
    // The walk is rooted at browser/ (its contents are depth 0), so this
    // tree sits exactly at the limit and must be accepted.
    assert!(tree_disk_usage(&base.join("browser")).is_ok());
    // Removal starts at the same contents depth, so it can delete exactly
    // the tree the walk accepted (it used to be one level deeper).
    assert!(remove_browser_tree_in_base(&base).unwrap());
    assert!(!base.join("browser").exists());
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn legacy_prune_shares_one_budget_across_entries() {
    let dir = temp_dir("legacy-budget");
    let legacy = dir.join("ses_legacy");
    std::fs::create_dir_all(&legacy).unwrap();
    for index in 0..3 {
        std::fs::write(legacy.join(format!("file-{index}")), b"x").unwrap();
    }
    let fd = open_dir_nofollow(&dir).unwrap().unwrap();
    // The top-level legacy directory needs three removals; a budget of two
    // stops it halfway instead of resetting per legacy entry.
    let mut budget = 2;
    let mut first_error = None;
    assert_eq!(
        prune_legacy_session_dirs_pass(fd, &mut budget, &mut first_error).unwrap(),
        0
    );
    assert_eq!(budget, 0);
    assert!(first_error.is_some(), "the capped tree is reported once");
    assert!(legacy.exists(), "a capped tree stays behind");
    // A fresh budget removes the directory and its remaining entry.
    let mut fresh = BROWSER_TREE_MAX_ENTRIES;
    let mut no_error = None;
    assert_eq!(
        prune_legacy_session_dirs_pass(fd, &mut fresh, &mut no_error).unwrap(),
        1
    );
    assert!(no_error.is_none());
    assert!(!legacy.exists());
    unsafe { libc::close(fd) };
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn legacy_prune_survives_a_hostile_deep_tree() {
    let dir = temp_dir("legacy-deep");
    let mut deep = dir.join("ses_legacy");
    for _ in 0..(BROWSER_TREE_MAX_DEPTH + 3) {
        deep = deep.join("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    let fd = open_dir_nofollow(&dir).unwrap().unwrap();
    // The depth cap error is logged, not propagated: the start stays up
    // and the leftover is left for manual cleanup (the owner deletion
    // endpoint shares the same depth bound).
    assert_eq!(prune_legacy_session_dirs(fd).unwrap(), 0);
    unsafe { libc::close(fd) };
    std::fs::remove_dir_all(&dir).unwrap();
}
