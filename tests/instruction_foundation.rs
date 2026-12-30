//! Synthetic tests for the instruction foundation, including the actual
//! sandbox helper; actual provider-step integration is tested separately.

use hans::config::{SandboxConfig, SandboxRuntime};
use hans::crypto::Crypto;
use hans::db::{NewMessage, Store};
use hans::instruction_state::{
    InstructionChange, InstructionSource, Observation, ObservationStatus, ObservedInstruction,
    SourceId,
};
use hans::sandbox::{InstructionFile, Sandbox, MAX_INSTRUCTION_FILE_BYTES};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join("hans-instructions-XXXXXX");
        let mut bytes = path.into_os_string().into_vec();
        bytes.push(0);
        assert!(!unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null());
        bytes.pop();
        Self(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn source(owner: &str, path: &str, observation: Observation) -> ObservedInstruction {
    ObservedInstruction {
        id: SourceId::from_logical(owner, "project-file", path),
        locator: Some(path.into()),
        observation,
    }
}
fn present(body: &str) -> Observation {
    Observation::Present(InstructionSource {
        kind: "agents".into(),
        name: "AGENTS.md".into(),
        revision: "content".into(),
        metadata: "".into(),
        body: Some(body.into()),
    })
}
fn assistant(store: &Store, session: &str, owner: &str, role: &str) -> i64 {
    store
        .add_message(
            session,
            owner,
            NewMessage {
                role,
                content: "synthetic result",
                ..Default::default()
            },
        )
        .unwrap()
        .id
}

#[test]
fn observed_delivery_cas_and_scope_survive_restart_and_reset() {
    let dir = Temp::new();
    let path = dir.0.join("db.sqlite");
    let key = Crypto::new([7; 32]);
    let store = Store::open_with_crypto(&path, key.clone()).unwrap();
    let a = store.create_session("alice", "fixture").unwrap().id;
    let b = store.create_session("bob", "fixture").unwrap().id;
    let old = assistant(&store, &a, "alice", "assistant");
    let root = source(
        "alice",
        "/workspace/project/AGENTS.md",
        present("root body"),
    );
    let child = source(
        "alice",
        "/workspace/project/child/AGENTS.md",
        Observation::Absent,
    );
    let initial = vec![root.clone(), child.clone()];

    assert!(store
        .prepare_instructions(&a, "bob", initial.clone(), false)
        .is_err());
    let first = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    assert_eq!(first.changes().len(), 1);
    // An old assistant row, foreign assistant row or newly persisted user
    // message cannot acknowledge delivery. Reprepare still sends the delta.
    assert!(!store.commit_instructions(first, old).unwrap());
    let foreign = assistant(&store, &b, "bob", "assistant");
    let pending = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    assert!(!store.commit_instructions(pending, foreign).unwrap());
    let pending = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    let user = assistant(&store, &a, "alice", "user");
    assert!(!store.commit_instructions(pending, user).unwrap());
    let failed = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    assert!(matches!(
        failed.changes(),
        [InstructionChange::Added { .. }]
    ));
    drop(failed); // provider failed/cancelled before persisting a completed step
    drop(store);

    let store = Store::open_with_crypto(&path, key).unwrap();
    let pending = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    assert!(matches!(
        pending.changes(),
        [InstructionChange::Added { .. }]
    ));
    let row = assistant(&store, &a, "alice", "assistant");
    assert!(store.commit_instructions(pending, row).unwrap());
    let unchanged = store
        .prepare_instructions(&a, "alice", initial.clone(), false)
        .unwrap();
    assert!(unchanged.changes().is_empty());
    let known = store.known_instructions(&a, "alice").unwrap();
    assert!(known
        .iter()
        .any(|entry| entry.status == ObservationStatus::Absent));
    assert!(store.known_instructions(&a, "bob").is_err());
    assert!(store.known_instructions(&b, "bob").unwrap().is_empty());

    // A compaction/reset integration must request a full authoritative
    // snapshot; this exercises that foundation flag, not actual compaction.
    let reset = store
        .prepare_instructions(&a, "alice", initial.clone(), true)
        .unwrap();
    assert!(reset.reset());
    assert!(matches!(
        reset.changes(),
        [InstructionChange::Replaced { .. }]
    ));
    // Later observation invalidates a prepared snapshot before commit.
    let changed = vec![
        source("alice", "/workspace/project/AGENTS.md", present("new body")),
        child.clone(),
    ];
    let latest = store
        .prepare_instructions(&a, "alice", changed.clone(), false)
        .unwrap();
    let row = assistant(&store, &a, "alice", "assistant");
    assert!(!store.commit_instructions(reset, row).unwrap());
    assert!(matches!(
        latest.changes(),
        [InstructionChange::Replaced { .. }]
    ));
    assert!(store.commit_instructions(latest, row).unwrap());

    let transient = vec![
        source(
            "alice",
            "/workspace/project/AGENTS.md",
            Observation::Transient,
        ),
        child.clone(),
    ];
    let retained = store
        .prepare_instructions(&a, "alice", transient, false)
        .unwrap();
    assert!(retained.changes().is_empty());
    assert!(store
        .known_instructions(&a, "alice")
        .unwrap()
        .iter()
        .any(|entry| entry.status == ObservationStatus::Transient
            && entry.source.as_ref().and_then(|s| s.body.as_deref()) == Some("new body")));

    let denied = vec![source(
        "alice",
        "/workspace/project/AGENTS.md",
        Observation::Denied,
    )];
    let removal = store
        .prepare_instructions(&a, "alice", denied, true)
        .unwrap();
    assert!(matches!(
        removal.changes(),
        [InstructionChange::Removed { .. }]
    ));
    let wire = serde_json::to_string(removal.changes()).unwrap();
    assert!(!wire.contains("AGENTS.md") && !wire.contains("new body") && !wire.contains("project"));
    assert!(store
        .known_instructions(&a, "alice")
        .unwrap()
        .iter()
        .all(|e| e.source.is_none() && e.locator.is_none()));
    let row = assistant(&store, &a, "alice", "assistant");
    assert!(store.commit_instructions(removal, row).unwrap());
    let no_resurrection = store
        .prepare_instructions(
            &a,
            "alice",
            vec![source(
                "alice",
                "/workspace/project/AGENTS.md",
                Observation::Transient,
            )],
            false,
        )
        .unwrap();
    assert!(no_resurrection.changes().is_empty());
    assert!(store
        .known_instructions(&a, "alice")
        .unwrap()
        .iter()
        .all(|e| e.source.is_none()));
}

#[test]
fn instruction_state_rekeys_and_rejects_oversized_manifest() {
    let dir = Temp::new();
    let path = dir.0.join("db.sqlite");
    let key = Crypto::new([7; 32]);
    let fresh = Crypto::new([8; 32]);
    let store = Store::open_with_crypto(&path, key.clone()).unwrap();
    let session = store.create_session("alice", "fixture").unwrap().id;
    let observed = vec![source("alice", "root", present("private fixture"))];
    store
        .prepare_instructions(&session, "alice", observed.clone(), false)
        .unwrap();
    let excessive = (0..200)
        .map(|i| source("alice", &format!("source-{i}"), present("x")))
        .collect();
    assert!(store
        .prepare_instructions(&session, "alice", excessive, false)
        .is_err());
    store.rekey(&key, &fresh).unwrap();
    drop(store);
    let reopened = Store::open_with_crypto(&path, fresh).unwrap();
    let state = reopened.known_instructions(&session, "alice").unwrap();
    assert_eq!(
        state[0].source.as_ref().unwrap().body.as_deref(),
        Some("private fixture")
    );
    assert_eq!(state[0].id, observed[0].id);
}

#[test]
fn instruction_state_requires_crypto_and_rekey_rolls_back() {
    let dir = Temp::new();
    let path = dir.0.join("crypto.sqlite");
    let disabled = Crypto::disabled();
    let store = Store::open_with_crypto(&path, disabled.clone()).unwrap();
    let session = store.create_session("alice", "legacy fixture").unwrap().id;
    let observed = vec![source("alice", "root", present("never in plaintext"))];
    assert!(store
        .prepare_instructions(&session, "alice", observed.clone(), false)
        .is_err());
    assert!(store
        .instruction_candidates(&session, "alice", "/workspace")
        .is_err());
    assert!(store
        .note_instruction_directories(&session, "alice", "/workspace", &["nested".into()])
        .is_err());
    assert!(store.known_instructions(&session, "alice").is_err());
    let read = rusqlite::Connection::open(&path).unwrap();
    let count: i64 = read
        .query_row("SELECT count(*) FROM instruction_observations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0, "disabled mode does not write instruction rows");
    drop(read);
    // Legacy databases with no instruction rows can still rotate keys.
    let key = Crypto::new([11; 32]);
    store.rekey(&disabled, &key).unwrap();
    drop(store);
    let store = Store::open_with_crypto(&path, key.clone()).unwrap();
    let prepared = store
        .prepare_instructions(&session, "alice", observed.clone(), false)
        .unwrap();
    let assistant = assistant(&store, &session, "alice", "assistant");
    let db = rusqlite::Connection::open(&path).unwrap();
    let raw = || -> (String, String) {
        (
            db.query_row(
                "SELECT sealed FROM instruction_observations WHERE session_id=?1",
                [&session],
                |row| row.get(0),
            )
            .unwrap(),
            db.query_row(
                "SELECT title FROM sessions WHERE id=?1",
                [&session],
                |row| row.get(0),
            )
            .unwrap(),
        )
    };
    let encrypted = raw();
    assert!(encrypted.0.starts_with(hans::crypto::PREFIX));
    assert!(!encrypted.0.contains("never in plaintext"));
    assert!(store.rekey(&key, &disabled).is_err());
    assert_eq!(
        raw(),
        encrypted,
        "disabled destination rolls back prior session records"
    );
    let fresh = Crypto::new([12; 32]);
    assert!(store.rekey(&disabled, &fresh).is_err());
    assert_eq!(
        raw(),
        encrypted,
        "disabled source rolls back prior session records"
    );
    let plain = key
        .decrypt_ns(
            "alice",
            &format!("instruction-observations-v1:{session}"),
            &encrypted.0,
        )
        .unwrap();
    db.execute(
        "UPDATE instruction_observations SET sealed=?1 WHERE session_id=?2",
        rusqlite::params![plain, session],
    )
    .unwrap();
    let tampered = raw();
    assert!(store.known_instructions(&session, "alice").is_err());
    assert!(store
        .prepare_instructions(&session, "alice", observed.clone(), false)
        .is_err());
    assert!(store
        .instruction_candidates(&session, "alice", "/workspace")
        .is_err());
    assert!(store
        .note_instruction_directories(&session, "alice", "/workspace", &["nested".into()])
        .is_err());
    assert!(store.commit_instructions(prepared, assistant).is_err());
    assert!(
        store.rekey(&key, &fresh).is_err(),
        "plaintext must never be silently promoted by rekey"
    );
    assert_eq!(
        raw(),
        tampered,
        "failed tampered rekey rolls back prior session records"
    );
    drop(db);
    drop(store);
    let store = Store::open_with_crypto(&path, disabled).unwrap();
    assert!(store.known_instructions(&session, "alice").is_err());
    assert!(store
        .prepare_instructions(&session, "alice", observed, false)
        .is_err());
}

fn sandbox_config(dir: PathBuf, runtime: SandboxRuntime) -> SandboxConfig {
    SandboxConfig {
        runtime,
        data_dir: dir,
        uid_base: 51000,
        command_timeout_ms: 10_000,
        max_output_bytes: 64 * 1024,
        code_timeout_ms: 10_000,
        code_max_output_bytes: 64 * 1024,
        code_max_heap_bytes: 32 * 1024 * 1024,
        cgroup_root: None,
        cgroup_memory_max_bytes: None,
        cgroup_pids_max: None,
        allow_network: true, // reader must still not receive network/shared access
        shared_folders: Vec::new(),
    }
}
fn exercises_reader(sandbox: &Sandbox) {
    for owner in ["alice", "bob"] {
        sandbox.ensure(owner).unwrap();
        sandbox
            .write_file(owner, "project/AGENTS.md", &format!("{owner}-root"), None)
            .unwrap();
        sandbox
            .write_file(
                owner,
                "project/nested/AGENTS.md",
                &format!("{owner}-nested"),
                None,
            )
            .unwrap();
    }
    let alice = sandbox.paths("alice").workspace;
    let bob = sandbox.paths("bob").workspace;
    sandbox
        .write_file("alice", "project/linkfile/stub", "fixture", None)
        .unwrap();
    sandbox
        .write_file("alice", "project/hard/fixture", "fixture", None)
        .unwrap();
    sandbox
        .write_file("alice", "project/fifo/stub", "fixture", None)
        .unwrap();
    std::fs::hard_link(
        alice.join("project/hard/fixture"),
        alice.join("project/hard/AGENTS.md"),
    )
    .unwrap();
    // FIFO is a real special file in an authorized owner directory and
    // must not block or be read. Under root, set the exact workspace UID.
    let fifo = std::ffi::CString::new(
        alice
            .join("project/fifo/AGENTS.md")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&alice).unwrap().uid();
        assert_eq!(unsafe { libc::chown(fifo.as_ptr(), uid, uid) }, 0);
    }
    symlink(
        bob.join("project/AGENTS.md"),
        alice.join("project/linkfile/AGENTS.md"),
    )
    .unwrap();
    symlink(bob.join("project/nested"), alice.join("project/linkdir")).unwrap();
    let large = "x".repeat(MAX_INSTRUCTION_FILE_BYTES + 1);
    sandbox
        .write_file("alice", "project/large/AGENTS.md", &large, None)
        .unwrap();
    sandbox
        .write_file(
            "alice",
            "project/permission/AGENTS.md",
            "forbidden fixture",
            None,
        )
        .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        alice.join("project/permission/AGENTS.md"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let dirs = [
        ".",
        "nested",
        "missing",
        "linkfile",
        "linkdir",
        "large",
        "hard",
        "fifo",
        "permission",
    ]
    .map(str::to_string);
    let reads = sandbox
        .read_scoped_instructions("alice", "/workspace/project", &dirs, None)
        .unwrap();
    assert_eq!(
        reads[0].result,
        InstructionFile::Present {
            body: "alice-root".into()
        }
    );
    assert_eq!(
        reads[1].result,
        InstructionFile::Present {
            body: "alice-nested".into()
        }
    );
    assert_eq!(reads[2].result, InstructionFile::Absent);
    assert_eq!(reads[3].result, InstructionFile::Denied);
    assert_eq!(reads[4].result, InstructionFile::Denied);
    assert_eq!(reads[5].result, InstructionFile::Denied);
    assert_eq!(reads[6].result, InstructionFile::Denied);
    assert_eq!(reads[7].result, InstructionFile::Denied);
    assert_eq!(reads[8].result, InstructionFile::Denied);
    assert!(sandbox
        .read_scoped_instructions("alice", "/workspace/../bob", &dirs, None)
        .is_err());
    assert!(sandbox
        .read_scoped_instructions("alice", "/workspace/project", &["../".into()], None)
        .is_err());
    assert!(sandbox
        .read_scoped_instructions("../bob", "/workspace/project", &dirs, None)
        .is_err());
    assert!(sandbox
        .read_scoped_instructions(
            "alice",
            "/workspace/project",
            &dirs,
            Some(&AtomicBool::new(true))
        )
        .is_err());
    sandbox
        .write_file("alice", "project/nested/AGENTS.md", "updated", None)
        .unwrap();
    let reads = sandbox
        .read_scoped_instructions("alice", "/workspace/project", &["nested".into()], None)
        .unwrap();
    assert_eq!(
        reads[0].result,
        InstructionFile::Present {
            body: "updated".into()
        }
    );
    std::fs::remove_file(alice.join("project/nested/AGENTS.md")).unwrap();
    let reads = sandbox
        .read_scoped_instructions("alice", "/workspace/project", &["nested".into()], None)
        .unwrap();
    assert_eq!(reads[0].result, InstructionFile::Absent);
    let reads = sandbox
        .read_scoped_instructions("bob", "/workspace/project", &[".".into()], None)
        .unwrap();
    assert_eq!(
        reads[0].result,
        InstructionFile::Present {
            body: "bob-root".into()
        }
    );
}

#[test]
fn local_reader_uses_same_nonroot_owner_and_no_symlinks() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("local reader case requires unprivileged user");
        return;
    }
    let dir = Temp::new();
    let sandbox = Sandbox::create(
        sandbox_config(dir.0.clone(), SandboxRuntime::Local),
        None,
        &mut |_| {},
    )
    .unwrap();
    exercises_reader(&sandbox);
}

#[cfg(target_os = "linux")]
#[test]
fn privileged_reader_actually_drops_to_distinct_workspace_uids() {
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            std::env::var("HANS_STRICT_INSTRUCTIONS").is_err(),
            "strict reader test needs root"
        );
        eprintln!("privileged reader case requires root");
        return;
    }
    let dir = Temp::new();
    let store = Arc::new(Store::open(&dir.0.join("binding.sqlite")).unwrap());
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o711)).unwrap();
    let root = dir.0.join("sandbox");
    let mut sandbox = Sandbox::create(
        sandbox_config(root, SandboxRuntime::Landlock),
        Some(Arc::new(|owner| match owner {
            "alice" => Ok(51000),
            "bob" => Ok(51001),
            _ => Err("unknown fixture owner".into()),
        })),
        &mut |_| {},
    )
    .unwrap();
    sandbox.set_binding_resolver(Arc::new(move |owner, uid, dev, ino| {
        store.check_workspace_binding(owner, uid, dev, ino)
    }));
    exercises_reader(&sandbox);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        std::fs::metadata(sandbox.paths("alice").workspace)
            .unwrap()
            .uid(),
        51000
    );
    assert_eq!(
        std::fs::metadata(sandbox.paths("bob").workspace)
            .unwrap()
            .uid(),
        51001
    );
    eprintln!("strict instructions tested two actual distinct workspace UIDs");
}
