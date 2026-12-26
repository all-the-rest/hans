use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hans-browser-paths-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // See config/tests.rs: fixtures must use canonical paths (no /var symlink).
    std::fs::canonicalize(&dir).unwrap()
}

#[test]
fn recursive_removal_streams_in_batches_and_removes_everything() {
    let dir = temp_dir("batched-remove");
    let root = dir.join("tree");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    for index in 0..(REMOVE_NAME_BATCH * 3 + 7) {
        std::fs::write(root.join(format!("file-{index}")), b"x").unwrap();
    }
    for index in 0..REMOVE_NAME_BATCH {
        std::fs::create_dir_all(root.join("nested").join(format!("dir-{index}"))).unwrap();
    }
    let fd = open_dir_nofollow(&root).unwrap().unwrap();
    // One batch never buffers more than the requested number of names.
    assert_eq!(read_name_batch(fd, 4).unwrap().len(), 4);
    remove_dir_contents_fd(fd).unwrap();
    unsafe { libc::close(fd) };
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn recursive_removal_stops_at_the_depth_cap() {
    let dir = temp_dir("depth-cap");
    let root = dir.join("tree");
    let mut deep = root.clone();
    for index in 0..6 {
        deep = deep.join(format!("level-{index}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("leaf"), b"x").unwrap();
    let fd = open_dir_nofollow(&root).unwrap().unwrap();
    let mut budget = 1_000;
    let error = remove_dir_contents_bounded(fd, 0, 2, &mut budget).unwrap_err();
    assert!(error.contains("maximum depth"), "{error}");
    // Retrying the DELETE endpoint cannot help: it is what hit this cap.
    assert!(
        !error.contains("DELETE /api/sessions"),
        "the depth error must not advise retrying the same DELETE: {error}"
    );
    assert!(error.contains("manually"), "{error}");
    // The bounded partial removal stops at the cap instead of recursing
    // further; a fresh unbounded call still cleans the tree.
    remove_dir_contents_fd(fd).unwrap();
    unsafe { libc::close(fd) };
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn recursive_removal_stops_at_the_entry_budget() {
    let dir = temp_dir("entry-budget");
    let root = dir.join("tree");
    std::fs::create_dir_all(&root).unwrap();
    for index in 0..5 {
        std::fs::write(root.join(format!("file-{index}")), b"x").unwrap();
    }
    let fd = open_dir_nofollow(&root).unwrap().unwrap();
    let mut budget = 3;
    let error =
        remove_dir_contents_bounded(fd, 0, BROWSER_TREE_MAX_DEPTH, &mut budget).unwrap_err();
    assert!(error.contains("entry budget"), "{error}");
    // Each run removes up to the budget, so a retry helps; manual cleanup
    // also works. The endpoint path is never named in the error.
    assert!(!error.contains("DELETE /api/sessions"), "{error}");
    assert!(error.contains("retry the owner deletion"), "{error}");
    assert!(error.contains("manually"), "{error}");
    assert_eq!(budget, 0);
    // At most the budgeted names were removed; the rest is still there.
    assert!(std::fs::read_dir(&root).unwrap().count() >= 2);
    remove_dir_contents_fd(fd).unwrap();
    unsafe { libc::close(fd) };
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_granted_binary_dir_rejects_sticky_directories() {
    use std::os::unix::fs::PermissionsExt;
    // This check walks ancestors for sandbox-UID traversability, so the
    // fixture cannot live under macOS's per-user 0700 temp tree; /tmp is
    // world-traversable on both Linux and macOS.
    let tmp_root = std::fs::canonicalize("/tmp").unwrap();
    let dir = tmp_root.join(format!(
        "hans-browser-paths-read-grant-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let binary = dir.join("browser");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1755)).unwrap();
    let error = binary_accessible_for_ids(&binary, 20000, 20000).unwrap_err();
    assert!(error.contains("world-writable/sticky"), "{error}");
    // A dedicated directory (0755) is accepted.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    binary_accessible_for_ids(&binary, 20000, 20000).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
