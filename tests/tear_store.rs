//! Pass 2 tear models: short generated sequences against the real SQLite
//! store. The only oracle state kept is what the store itself just returned
//! (session/function records, claim tokens) or a snapshot read immediately
//! before an operation — no shadow store is re-implemented.

use hans::automation_store::NewAutomation;
use hans::crypto::Crypto;
use hans::db::{NewMessage, Session, Store};
use hans::function_store::{valid_name, StoredFunction};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use tear_pbt::prelude::*;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

fn temp_store(tag: &str) -> (Store, Cleanup) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("hans-tear-{tag}-{}-{n}.sqlite", std::process::id()));
    let store = Store::open_with_crypto(&path, Crypto::new([11u8; 32])).unwrap();
    (store, Cleanup(path))
}

const USERS: [&str; 2] = ["alice", "bob"];
fn other(user: &str) -> &'static str {
    if user == "alice" {
        "bob"
    } else {
        "alice"
    }
}

// ---------- sessions: isolation, sharing switches, cascade delete ----------

#[tear_pbt::test]
fn session_sequence_preserves_isolation_and_sharing_rules() {
    let op = gens::tuple((
        gens::u8_range(0..=6),
        gens::u8_range(0..=1),
        gens::u8_range(0..=8),
        gens::string().max_len(10),
        gens::bool(),
    ));
    property(gens::vec(op, 1..=10), |cx, ops| {
        cx.collect("session-sequence");
        let (store, _guard) = temp_store("sessions");
        let root = store.create_session("alice", "root").unwrap();
        let child = store
            .create_agent_session("alice", "child", "general", Some(&root.id))
            .unwrap();
        let bob_root = store.create_session("bob", "bob root").unwrap();
        let mut sessions: Vec<Session> = vec![root, child, bob_root];

        for (kind, actor_idx, target_idx, text, flag) in ops {
            let actor = USERS[actor_idx as usize];
            let idx = target_idx as usize % sessions.len();
            let target = sessions[idx].clone();
            let owner = target.username.clone();
            let present = store.get_session(&target.id, &owner).unwrap();
            match kind {
                // add a message
                0 => {
                    let result = store.add_message(
                        &target.id,
                        actor,
                        NewMessage {
                            role: "user",
                            content: &text,
                            ..Default::default()
                        },
                    );
                    if present.is_some() && actor == owner {
                        let sent = result.unwrap();
                        prop_assert_eq!(sent.content, text, "message content changed");
                        let messages = store.list_messages(&target.id, &owner, 100).unwrap();
                        prop_assert_eq!(
                            messages.last().map(|m| m.content.as_str()),
                            Some(text.as_str()),
                            "last message is not the one just added"
                        );
                    } else {
                        prop_assert!(result.is_err(), "foreign/deleted add_message succeeded");
                    }
                }
                // rename
                1 => {
                    let before = present.as_ref().map(|s| s.title.clone());
                    store.rename_session(&target.id, actor, &text).unwrap();
                    let after = store.get_session(&target.id, &owner).unwrap();
                    if present.is_some() && actor == owner {
                        prop_assert_eq!(after.map(|s| s.title), Some(text.clone()));
                    } else {
                        prop_assert_eq!(
                            after.map(|s| s.title),
                            before,
                            "foreign rename changed title"
                        );
                    }
                }
                // delete (cascades to same-owner descendants)
                2 => {
                    let expected = present.is_some() && actor == owner;
                    let deleted = store.delete_session(&target.id, actor).unwrap();
                    prop_assert_eq!(
                        deleted,
                        expected,
                        "delete result for {actor} on {owner} session"
                    );
                    if deleted {
                        prop_assert!(
                            store.get_session(&target.id, &owner).unwrap().is_none(),
                            "deleted session still readable"
                        );
                        for s in &sessions {
                            if s.parent_id.as_deref() == Some(&target.id) {
                                prop_assert!(
                                    store.get_session(&s.id, &s.username).unwrap().is_none(),
                                    "child survived parent delete"
                                );
                            }
                        }
                    }
                }
                // grant / revoke share (target: the other user, or self when flag)
                3 | 4 => {
                    let grantee = if flag { actor } else { other(actor) };
                    let before = store
                        .get_readable_session(&target.id, grantee, false, true)
                        .unwrap()
                        .is_some();
                    if kind == 3 {
                        store.grant_share(&target.id, actor, grantee).unwrap();
                    } else {
                        store.revoke_share(&target.id, actor, grantee).unwrap();
                    }
                    let after = store
                        .get_readable_session(&target.id, grantee, false, true)
                        .unwrap()
                        .is_some();
                    if !(present.is_some() && actor == owner) {
                        prop_assert_eq!(
                            after,
                            before,
                            "non-owner share mutation changed readability"
                        );
                    } else if kind == 3 {
                        let (users, _) = store.shares(&target.id, &owner).unwrap().unwrap();
                        prop_assert!(users.iter().any(|u| u == grantee), "grant not recorded");
                    } else {
                        let (users, _) = store.shares(&target.id, &owner).unwrap().unwrap();
                        prop_assert!(
                            !users.iter().any(|u| u == grantee),
                            "revoked grant still recorded"
                        );
                    }
                }
                // set public flag
                5 => {
                    store.set_shared_public(&target.id, actor, flag).unwrap();
                    if present.is_some() {
                        let (_, public) = store.shares(&target.id, &owner).unwrap().unwrap();
                        if actor == owner {
                            prop_assert_eq!(public, flag, "owner public flag not applied");
                        }
                        // Readable through the public switch follows the
                        // flag — for root sessions. A descendant also stays
                        // readable via a public ancestor (the readable SQL
                        // recurses), so only the flag itself is asserted there.
                        if actor == owner && target.parent_id.is_none() {
                            let readable = store
                                .get_readable_session(&target.id, other(&owner), true, false)
                                .unwrap()
                                .is_some();
                            prop_assert_eq!(readable, flag, "public switch disagrees with flag");
                        }
                    }
                }
                // create a child session
                _ => {
                    let result =
                        store.create_agent_session(actor, &text, "general", Some(&target.id));
                    if present.is_some() && actor == owner {
                        let child = result.unwrap();
                        prop_assert_eq!(child.parent_id.as_deref(), Some(target.id.as_str()));
                        prop_assert_eq!(child.username, actor);
                        sessions.push(child);
                    } else {
                        prop_assert!(result.is_err(), "child of foreign/missing parent created");
                    }
                }
            }
            // Global invariants after every step, from observed snapshots.
            for s in &sessions {
                prop_assert!(
                    store
                        .get_session(&s.id, other(&s.username))
                        .unwrap()
                        .is_none(),
                    "foreign get_session leaked {}",
                    s.id
                );
            }
            let bob_ids: Vec<String> = store
                .list_sessions("bob")
                .unwrap()
                .into_iter()
                .map(|s| s.id)
                .collect();
            for s in &sessions {
                if s.username == "bob" {
                    continue;
                }
                prop_assert!(!bob_ids.contains(&s.id), "bob list contains alice session");
            }
            let own_only: Vec<String> = store
                .list_readable_sessions("bob", false, false)
                .unwrap()
                .into_iter()
                .map(|s| s.id)
                .collect();
            prop_assert!(
                own_only.iter().all(|id| bob_ids.contains(id)),
                "readable-with-switches-off escaped ownership"
            );
        }
    })
    .check();
}

// ---------- persisted functions ----------

#[tear_pbt::test]
fn function_sequence_preserves_owner_scope_and_identity() {
    let op = gens::tuple((
        gens::u8_range(0..=2),
        gens::u8_range(0..=1),
        gens::u8_range(0..=2),
        gens::u8_range(0..=2),
        gens::u8_range(0..=3),
    ));
    property(gens::vec(op, 1..=10), |cx, ops| {
        cx.collect("function-sequence");
        let (store, _guard) = temp_store("functions");
        let projects = ["", "proj", "p2"];
        let names = ["f1", "f2", "fn.x"];
        let sources = ["", "  ", "return 1", "x"];
        let mut records: Vec<StoredFunction> = Vec::new();

        for (kind, actor_idx, proj_idx, name_idx, src_idx) in ops {
            let actor = USERS[actor_idx as usize];
            let project = projects[proj_idx as usize];
            let name = names[name_idx as usize];
            let source = sources[src_idx as usize];
            match kind {
                0 => {
                    let before = store.get_function_by_name(actor, project, name).unwrap();
                    let result = store.upsert_function(actor, project, name, source);
                    if source.trim().is_empty() {
                        prop_assert!(result.is_err(), "blank source stored");
                    } else {
                        let saved = result.unwrap();
                        prop_assert_eq!(saved.source.as_deref(), Some(source));
                        prop_assert_eq!(saved.username, actor);
                        if let Some(old) = &before {
                            prop_assert_eq!(saved.id, old.id, "upsert changed identity");
                            prop_assert_eq!(saved.call_count, old.call_count, "upsert reset calls");
                        }
                        if records.iter().all(|r| r.id != saved.id) {
                            records.push(saved);
                        }
                    }
                }
                1 if !records.is_empty() => {
                    let rec = records[(name_idx as usize) % records.len()].clone();
                    let existed = store
                        .get_function(&rec.id, &rec.username)
                        .unwrap()
                        .is_some();
                    let expected = existed && actor == rec.username;
                    let deleted = store.delete_function(&rec.id, actor).unwrap();
                    prop_assert_eq!(deleted, expected, "delete result mismatch");
                    if expected {
                        prop_assert!(store
                            .get_function(&rec.id, &rec.username)
                            .unwrap()
                            .is_none());
                    } else if existed {
                        prop_assert!(store
                            .get_function(&rec.id, &rec.username)
                            .unwrap()
                            .is_some());
                    }
                }
                _ if !records.is_empty() => {
                    let rec = records[(src_idx as usize) % records.len()].clone();
                    let before = store.get_function(&rec.id, &rec.username).unwrap();
                    let noted = store.note_function_call(&rec.id).unwrap();
                    prop_assert_eq!(noted, before.is_some());
                    if let Some(before) = before {
                        let after = store.get_function(&rec.id, &rec.username).unwrap().unwrap();
                        prop_assert_eq!(
                            after.call_count,
                            before.call_count + 1,
                            "call not counted once"
                        );
                    }
                }
                _ => {}
            }
            for user in USERS {
                let listed = store.list_functions(user).unwrap();
                prop_assert_eq!(listed.len(), store.count_functions(user).unwrap());
                for item in &listed {
                    prop_assert_eq!(item.username, user, "list escaped ownership");
                    prop_assert!(item.source.is_none(), "list leaked source");
                    prop_assert!(
                        store.get_function(&item.id, other(user)).unwrap().is_none(),
                        "foreign get_function leaked"
                    );
                }
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn function_name_rules_match_the_documented_charset() {
    property(
        gens::string_of(
            gens::constant_from(['a', 'Z', '0', '.', '_', '-', '!', ' ', '/', 'é']),
            0..=8,
        ),
        |cx, name| {
            cx.collect("function-name");
            let bytes = name.as_bytes();
            let expected = !bytes.is_empty()
                && bytes.len() <= 64
                && bytes[0].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            prop_assert_eq!(valid_name(&name), expected, "{name:?}");
        },
    )
    .check();
}

// ---------- automations: reserve/settle claim protocol ----------

#[tear_pbt::test]
fn automation_claim_sequence_admits_one_holder_and_owner_only_settle() {
    let op = gens::tuple((
        gens::u8_range(0..=6),
        gens::u8_range(0..=1),
        gens::usize_range(0..=5),
        gens::bool(),
    ));
    property(gens::vec(op, 1..=12), |cx, ops| {
        cx.collect("automation-claims");
        let (store, _guard) = temp_store("automations");
        let trigger = json!({"type": "every", "seconds": 60});
        let action = json!({"type": "prompt", "prompt": "hi"});
        let args = json!({});
        let insert = |store: &Store| {
            store
                .insert_automation(NewAutomation {
                    id: "aut_1".to_string(),
                    username: "alice",
                    session_id: "ses_x",
                    name: "job",
                    trigger: &trigger,
                    action: &action,
                    tz: "UTC",
                    next_due_at: 1000,
                    expires_at: None,
                    args: &args,
                })
                .unwrap()
        };
        insert(&store);
        let nows = [0i64, 1000, 1500, 2000, 3000, 100_000];
        // (token, run_count while held) straight from the reserve replies.
        let mut held: Option<(String, i64)> = None;

        for (kind, actor_idx, now_idx, flag) in ops {
            let actor = USERS[actor_idx as usize];
            let now = nows[now_idx];
            let before = store.get_automation("aut_1", "alice").unwrap();
            prop_assert!(
                store.get_automation("aut_1", "bob").unwrap().is_none(),
                "foreign get_automation leaked"
            );
            match kind {
                0 | 1 => {
                    // 0 = scheduled reserve, 1 = manual reserve_now
                    let Some(row) = &before else { continue };
                    let lease = 100;
                    let result = if kind == 0 {
                        store.reserve_automation(
                            "aut_1",
                            actor,
                            row.run_count,
                            row.next_due_at,
                            now,
                            lease,
                        )
                    } else {
                        store.reserve_automation_now(
                            "aut_1",
                            actor,
                            row.run_count,
                            row.next_due_at,
                            now,
                            lease,
                        )
                    }
                    .unwrap();
                    let retry_blocks =
                        kind == 0 && row.retry_at.map(|retry| retry > now).unwrap_or(false);
                    let expected = actor == "alice"
                        && row.status == "active"
                        && row.claim.is_none()
                        && !retry_blocks;
                    if expected {
                        let token = result.expect("reserve refused an unclaimed active row");
                        prop_assert_ne!(token, "");
                        held = Some((token.clone(), row.run_count + 1));
                        let after = store.get_automation("aut_1", "alice").unwrap().unwrap();
                        prop_assert_eq!(after.claim.as_deref(), Some(token.as_str()));
                        prop_assert_eq!(after.run_count, row.run_count + 1);
                        prop_assert_eq!(after.lease_until, Some(now + lease));
                    } else {
                        prop_assert!(result.is_none(), "second/foreign reserve won the claim");
                        let after = store.get_automation("aut_1", "alice").unwrap().unwrap();
                        prop_assert_eq!(after.claim, row.claim, "refused reserve changed claim");
                        prop_assert_eq!(after.run_count, row.run_count);
                    }
                }
                2 => {
                    let Some(row) = &before else { continue };
                    let Some((token, held_run_count)) = held.clone() else {
                        continue;
                    };
                    let presented = if flag {
                        token.clone()
                    } else {
                        "bogus-token".to_string()
                    };
                    let next_due = if flag { Some(5000) } else { None };
                    let settled = store
                        .settle_automation(
                            "aut_1",
                            actor,
                            held_run_count,
                            &presented,
                            next_due,
                            None,
                            "ok",
                            Some("out"),
                            None,
                            None,
                        )
                        .unwrap();
                    let expected = flag
                        && actor == "alice"
                        && row.claim.as_deref() == Some(token.as_str())
                        && row.status == "active"
                        && row.run_count == held_run_count;
                    prop_assert_eq!(
                        settled,
                        expected,
                        "settle result mismatch (actor={actor}, flag={flag})"
                    );
                    let after = store.get_automation("aut_1", "alice").unwrap().unwrap();
                    if expected {
                        prop_assert!(after.claim.is_none(), "settled row still claimed");
                        prop_assert_eq!(after.last_outcome.as_deref(), Some("ok"));
                        prop_assert_eq!(after.last_output.as_deref(), Some("out"));
                        if let Some(due) = next_due {
                            prop_assert_eq!(after.next_due_at, due);
                        }
                        held = None;
                    } else {
                        prop_assert_eq!(after.claim, row.claim, "refused settle changed claim");
                        prop_assert_eq!(after.next_due_at, row.next_due_at);
                        prop_assert_eq!(after.last_outcome, row.last_outcome);
                    }
                }
                3 | 4 => {
                    let status = if kind == 3 { "paused" } else { "active" };
                    let expected = before.is_some() && actor == "alice";
                    let changed = store.set_automation_status("aut_1", actor, status).unwrap();
                    prop_assert_eq!(changed, expected);
                    if expected {
                        let after = store.get_automation("aut_1", "alice").unwrap().unwrap();
                        prop_assert_eq!(after.status, status);
                        prop_assert!(after.claim.is_none(), "status change kept claim");
                        held = None;
                    }
                }
                5 => {
                    if let Some(row) = &before {
                        let releasable = row.claim.is_some()
                            && row.lease_until.map(|until| until <= now).unwrap_or(false);
                        let released = store.release_stale_claims(now).unwrap();
                        prop_assert_eq!(released, if releasable { 1 } else { 0 });
                        if releasable {
                            held = None;
                        }
                    }
                }
                _ => {
                    if before.is_some() {
                        let expected = actor == "alice";
                        let deleted = store.delete_automation("aut_1", actor).unwrap();
                        prop_assert_eq!(deleted, expected);
                        if deleted {
                            held = None;
                            prop_assert!(store.get_automation("aut_1", "alice").unwrap().is_none());
                        }
                    } else {
                        insert(&store);
                        held = None;
                    }
                }
            }
        }
    })
    .check();
}

// ---------- goals: plugin command state machine against the real store ----------

#[tear_pbt::test]
fn goal_command_sequence_follows_the_documented_transitions() {
    use hans::commands::CommandContext;
    use hans::config::{SandboxConfig, SandboxRuntime};
    use hans::config_plugins::PluginsConfig;
    use hans::plugins::Plugins;
    use hans::sandbox::Sandbox;
    use serde_json::Value as JsonValue;
    use std::sync::Arc;

    let op = gens::tuple((
        gens::u8_range(0..=5),
        gens::u8_range(0..=2),
        gens::u8_range(0..=3),
        gens::bool(),
    ));
    property(gens::vec(op, 1..=8), |cx, ops| {
        cx.collect("goal-sequence");
        let (store, _guard) = temp_store("goals");
        let session = store.create_session("alice", "goal model").unwrap();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("hans-tear-goals-{}-{n}", std::process::id()));
        let sandbox = Sandbox::create(
            SandboxConfig {
                runtime: SandboxRuntime::Local,
                data_dir: base.clone(),
                uid_base: 27_800,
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
        .unwrap();
        let texts = ["alpha", "beta goal", "ship v1"];
        let verify_cmds = ["true", "false", "none", "exit 3"];

        let store = Arc::new(store);
        let sandbox = Arc::new(sandbox);
        let plugins = Plugins::from_config(&PluginsConfig::default()).unwrap();
        let load = |store: &Store, id: &str| -> Option<JsonValue> {
            hans::plugin_state::load(store, "goal", id).unwrap()
        };
        let run = |&(kind, idx, cmd_idx, flag): &(u8, u8, u8, bool)| {
            let before = load(&store, &session.id);
            let args = match kind {
                0 => texts[idx as usize].to_string(),
                1 => format!("verify {}", verify_cmds[cmd_idx as usize]),
                2 => "verify".to_string(),
                3 => "pause".to_string(),
                4 => "resume".to_string(),
                _ if flag => "a".repeat(8193),
                _ => "clear".to_string(),
            };
            let mut events: Vec<JsonValue> = Vec::new();
            let mut emit = |event: &JsonValue| -> bool {
                events.push(event.clone());
                true
            };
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
            hans::commands::run(&mut ctx, "goal", &args).unwrap();
            drop(ctx);
            let after = load(&store, &session.id);
            let verify = |goal: &Option<JsonValue>| -> JsonValue {
                goal.as_ref()
                    .map(|goal| goal["verify"].clone())
                    .unwrap_or(JsonValue::Null)
            };
            let last_check = |goal: &Option<JsonValue>| -> JsonValue {
                goal.as_ref()
                    .map(|goal| goal["lastCheck"].clone())
                    .unwrap_or(JsonValue::Null)
            };
            match kind {
                0 => {
                    let goal = after.as_ref().expect("set must create a goal");
                    prop_assert_eq!(goal["text"].as_str(), Some(texts[idx as usize]));
                    prop_assert_eq!(goal["status"].as_str(), Some("active"));
                    prop_assert_eq!(verify(&after), verify(&before));
                    prop_assert!(last_check(&after).is_null());
                }
                1 => {
                    let cmd = verify_cmds[cmd_idx as usize];
                    match &before {
                        None => prop_assert!(after.is_none(), "verify-cmd created a goal"),
                        Some(prev) => {
                            let goal = after.as_ref().unwrap();
                            prop_assert_eq!(goal["status"].as_str(), Some("active"));
                            let expected = if cmd == "none" {
                                JsonValue::Null
                            } else {
                                JsonValue::String(cmd.to_string())
                            };
                            prop_assert_eq!(verify(&after), expected);
                            prop_assert_eq!(goal["text"].as_str(), prev["text"].as_str());
                            prop_assert!(last_check(&after).is_null());
                        }
                    }
                }
                2 => match &before {
                    None => prop_assert!(after.is_none()),
                    Some(prev) => match prev["verify"].as_str() {
                        None => prop_assert_eq!(after.as_ref(), Some(prev)),
                        Some(cmd) => {
                            let goal = after.as_ref().unwrap();
                            let expect_ok = cmd == "true";
                            prop_assert_eq!(
                                goal["status"].as_str(),
                                Some(if expect_ok { "verified" } else { "paused" }),
                                "verify cmd {}",
                                cmd
                            );
                            let check = &goal["lastCheck"];
                            prop_assert_eq!(check["ok"].as_bool(), Some(expect_ok));
                            let code = if cmd == "exit 3" {
                                3
                            } else if expect_ok {
                                0
                            } else {
                                1
                            };
                            prop_assert_eq!(check["code"].as_i64(), Some(code));
                            prop_assert_eq!(goal["text"].as_str(), prev["text"].as_str());
                            prop_assert_eq!(goal["verify"].as_str(), Some(cmd));
                        }
                    },
                },
                3 => match &before {
                    None => prop_assert!(after.is_none()),
                    Some(prev) if prev["status"] == "paused" => {
                        prop_assert_eq!(after.as_ref(), Some(prev))
                    }
                    Some(prev) => {
                        let goal = after.as_ref().unwrap();
                        prop_assert_eq!(goal["status"].as_str(), Some("paused"));
                        prop_assert_eq!(goal["text"].as_str(), prev["text"].as_str());
                        prop_assert_eq!(goal["verify"].clone(), prev["verify"].clone());
                        prop_assert_eq!(goal["lastCheck"].clone(), prev["lastCheck"].clone());
                    }
                },
                4 => match &before {
                    None => prop_assert!(after.is_none()),
                    Some(prev) if prev["status"] == "active" => {
                        prop_assert_eq!(after.as_ref(), Some(prev))
                    }
                    Some(prev) => {
                        let goal = after.as_ref().unwrap();
                        prop_assert_eq!(goal["status"].as_str(), Some("active"));
                        prop_assert_eq!(goal["text"].as_str(), prev["text"].as_str());
                        prop_assert_eq!(goal["verify"].clone(), prev["verify"].clone());
                        prop_assert_eq!(goal["lastCheck"].clone(), prev["lastCheck"].clone());
                    }
                },
                _ if flag => {
                    prop_assert_eq!(after, before, "over-long goal text changed the goal")
                }
                _ => prop_assert!(after.is_none(), "clear left a goal"),
            }
            let _ = events;
        };
        for op in &ops {
            run(op);
        }
        let _ = std::fs::remove_dir_all(&base);
    })
    .runs(12)
    .check();
}

// ---------- glob `**` performance ----------

/// Many `**` segments against a deep path must stay fast.
#[tear_pbt::test]
fn glob_many_star_star_segments_stay_fast() {
    use hans::config::{SandboxConfig, SandboxRuntime};
    use hans::sandbox::Sandbox;
    use hans::tools::execute_tool_value;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Instant;

    property(gens::u8_range(8..=10), |cx, stars| {
        cx.collect("glob-stars");
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("hans-tear-glob-{}-{n}", std::process::id()));
        let sandbox = Arc::new(
            Sandbox::create(
                SandboxConfig {
                    runtime: SandboxRuntime::Local,
                    data_dir: base.clone(),
                    uid_base: 27_700,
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
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let mut path = String::new();
        for _ in 0..14 {
            path.push_str("a/");
        }
        path.push_str("f.txt");
        execute_tool_value(
            &sandbox,
            "alice",
            "write_file",
            &json!({"path": path, "content": "x"}),
            &cancel,
        )
        .unwrap();
        let pattern = format!("{}z", "**/".repeat(stars as usize));
        let start = Instant::now();
        execute_tool_value(
            &sandbox,
            "alice",
            "glob",
            &json!({"pattern": pattern, "limit": 5}),
            &cancel,
        )
        .unwrap();
        let elapsed = start.elapsed();
        let _ = std::fs::remove_dir_all(&base);
        prop_assert!(
            elapsed.as_millis() < 500,
            "{stars} `**` segments took {elapsed:?}"
        );
    })
    .example(10)
    .runs(1)
    .max_shrink_trials(3)
    .check();
}

#[test]
fn glob_overlong_pattern_is_rejected() {
    use hans::config::{SandboxConfig, SandboxRuntime};
    use hans::sandbox::Sandbox;
    use hans::tools::execute_tool_value;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("hans-tear-glob-long-{}-{n}", std::process::id()));
    let sandbox = Arc::new(
        Sandbox::create(
            SandboxConfig {
                runtime: SandboxRuntime::Local,
                data_dir: base.clone(),
                uid_base: 27_700,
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
    );
    let cancel = Arc::new(AtomicBool::new(false));
    execute_tool_value(
        &sandbox,
        "alice",
        "write_file",
        &json!({"path": "f.txt", "content": "x"}),
        &cancel,
    )
    .unwrap();
    let error = execute_tool_value(
        &sandbox,
        "alice",
        "glob",
        &json!({"pattern": "*".repeat(5000), "limit": 5}),
        &cancel,
    )
    .unwrap_err();
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        error.contains("too long") && error.contains("1024"),
        "overlong glob pattern error should mention too long/1024: {error}"
    );
}

// ---------- automations: update/CAS and event subscription reset (#98) ----------

#[tear_pbt::test]
fn automation_update_respects_claims_owner_scope_and_subscription_reset() {
    use hans::automation_store::UpdateAutomation;
    let op = gens::tuple((
        gens::u8_range(0..=3),
        gens::u8_range(0..=1),
        gens::bool(),
        gens::u8_range(0..=255),
    ));
    property(gens::vec(op, 1..=12), |cx, ops| {
        cx.collect("automation-update");
        let (store, _guard) = temp_store("automation-update");
        let trigger = json!({"type": "every", "seconds": 60});
        let action = json!({"type": "prompt", "prompt": "hi"});
        let args = json!({});
        store
            .insert_automation(NewAutomation {
                id: "aut_u".to_string(),
                username: "alice",
                session_id: "ses_x",
                name: "initial",
                trigger: &trigger,
                action: &action,
                tz: "UTC",
                next_due_at: 1000,
                expires_at: None,
                args: &args,
            })
            .unwrap();
        store
            .ensure_event_subscription("aut_u", "srv_old", "ev_old")
            .unwrap();
        let mut held: Option<(String, i64)> = None;

        for (kind, actor_idx, flag, name_seed) in ops {
            let actor = USERS[actor_idx as usize];
            let before = store.get_automation("aut_u", "alice").unwrap().unwrap();
            let sub_before = store.event_subscription("aut_u").unwrap();
            match kind {
                0 => {
                    let row = &before;
                    let token = store
                        .reserve_automation(
                            "aut_u",
                            actor,
                            row.run_count,
                            row.next_due_at,
                            500,
                            60_000,
                        )
                        .unwrap();
                    let expected = actor == "alice" && row.claim.is_none();
                    if expected {
                        let token = token.expect("unclaimed owner reserve must win");
                        held = Some((token.clone(), row.run_count + 1));
                        let after = store.get_automation("aut_u", "alice").unwrap().unwrap();
                        prop_assert_eq!(after.claim.as_deref(), Some(token.as_str()));
                        prop_assert_eq!(after.run_count, row.run_count + 1);
                    } else {
                        prop_assert!(token.is_none(), "foreign/second reserve won");
                        let after = store.get_automation("aut_u", "alice").unwrap().unwrap();
                        prop_assert_eq!(after.claim, row.claim);
                        prop_assert_eq!(after.run_count, row.run_count);
                    }
                }
                1 => {
                    let Some((token, held_count)) = held.clone() else {
                        continue;
                    };
                    let presented = if flag {
                        token.clone()
                    } else {
                        "wrong".to_string()
                    };
                    let settled = store
                        .settle_automation(
                            "aut_u",
                            actor,
                            held_count,
                            &presented,
                            Some(2000),
                            None,
                            "ok",
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                    let expected =
                        actor == "alice" && before.claim.as_deref() == Some(token.as_str()) && flag;
                    prop_assert_eq!(settled, expected);
                    if expected {
                        held = None;
                    }
                }
                2 | 3 => {
                    let trigger_json = if kind == 2 {
                        json!({"type": "event", "server": "srv_new", "event": "ev_new"})
                    } else {
                        json!({"type": "every", "seconds": 120})
                    };
                    let event_reset = if kind == 2 {
                        Some(Some(("srv_new", "ev_new")))
                    } else {
                        Some(None)
                    };
                    let name = format!("renamed-{name_seed}");
                    let updated = store
                        .update_automation(
                            UpdateAutomation {
                                id: "aut_u",
                                username: actor,
                                name: &name,
                                trigger: &trigger_json,
                                action: &action,
                                tz: "Europe/Berlin",
                                next_due_at: 7000,
                                expires_at: Some(9000),
                                args: &json!({"k": name_seed}),
                            },
                            event_reset,
                        )
                        .unwrap();
                    let expected = actor == "alice" && before.claim.is_none();
                    prop_assert_eq!(updated, expected, "update guard/owner mismatch");
                    let after = store.get_automation("aut_u", "alice").unwrap().unwrap();
                    let sub_after = store.event_subscription("aut_u").unwrap();
                    if expected {
                        prop_assert_eq!(after.name, name);
                        prop_assert_eq!(after.trigger, trigger_json);
                        prop_assert_eq!(after.tz, "Europe/Berlin");
                        prop_assert_eq!(after.next_due_at, 7000);
                        prop_assert_eq!(after.expires_at, Some(9000));
                        if kind == 2 {
                            let sub = sub_after.expect("reset installed subscription");
                            prop_assert_eq!(
                                (sub.server.as_str(), sub.event_name.as_str()),
                                ("srv_new", "ev_new")
                            );
                        } else {
                            prop_assert!(
                                sub_after.is_none(),
                                "reset to no event must clear subscription"
                            );
                        }
                    } else {
                        prop_assert_eq!(after.name, before.name);
                        prop_assert_eq!(after.trigger, before.trigger);
                        prop_assert_eq!(after.next_due_at, before.next_due_at);
                        prop_assert_eq!(after.expires_at, before.expires_at);
                        prop_assert_eq!(
                            sub_after.map(|s| (s.server, s.event_name)),
                            sub_before.map(|s| (s.server, s.event_name)),
                            "refused update changed subscription"
                        );
                    }
                }
                _ => {}
            }
        }
    })
    .check();
}
