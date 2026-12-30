//! Captured native provider envelopes. No paid calls, credentials or user data.
use super::*;

impl Fixture {
    pub(super) fn create_with_profile(
        runtime: &str,
        allow_network: bool,
        shared: bool,
        mcp: Value,
        profile: Value,
    ) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(crate::db::random_id("hans-prompt-contract-"));
        std::fs::create_dir(&dir).unwrap();
        let shared_dir = dir.join("shared");
        if shared {
            std::fs::create_dir(&shared_dir).unwrap();
        }
        let mut cfg = json!({
            "secret":"0123456789abcdef0123456789abcdef","db":dir.join("state.db"),
            "users":[{"username":"alice","passwordHash":"scrypt$test","role":"admin"}],
            "sandbox":{"runtime":runtime,"dataDir":dir.join("sandbox"),"uidBase":33101,"allowNetwork":allow_network},
            "provider":{"type":"fake","script":[]},
            "agent":{"maxSteps":5,"historyMessages":2,"maxSubagentDepth":1,"promptProfile":profile},
            "limits":{"messagesPerMinute":1000,"toolCallsPerMinute":1000},"mcp":mcp,
            "web":{"appBundles":[{"src":"https://fixture.invalid/app.js","version":"v1","sha256":"a".repeat(64)}]}
        });
        if shared {
            cfg["sandbox"]["sharedFolders"] = json!([shared_dir]);
        }
        let config = validate_config(&cfg, "prompt-contract").unwrap();
        let sandbox = match Sandbox::create(config.sandbox.clone(), None, &mut |_| {}) {
            Ok(sandbox) => Arc::new(sandbox),
            Err(error) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(error);
            }
        };
        let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::new([7; 32])).unwrap());
        let capture = Arc::new(Captured::default());
        let manager = Arc::new(McpManager::new(&config.mcp));
        manager.set_tool_policy(store.clone(), "alice".into());
        let mut agent = Agent::new(
            store.clone(),
            sandbox.clone(),
            capture.clone(),
            config.agent.clone(),
            Arc::new(config.clone()),
            config.limits.clone(),
            Arc::new(RateLimiter::new()),
            manager.clone(),
        );
        agent.set_models(Some(Arc::new(crate::models::ModelRegistry::from_parts(
            vec![
                ("gpt-fixture".into(), capture.clone()),
                ("claude-fixture".into(), capture.clone()),
                ("kimi-fixture".into(), capture.clone()),
                ("unknown-fixture".into(), capture.clone()),
            ],
            None,
        ))));
        agent.set_plugins(Arc::new(
            crate::plugins::Plugins::from_config(&crate::config_plugins::PluginsConfig::default())
                .unwrap(),
        ));
        Ok(Self {
            dir,
            config,
            sandbox,
            store,
            capture,
            manager,
            agent,
        })
    }
}

#[test]
fn profile_variants_scopes_and_effective_tool_offers() {
    let baseline = Fixture::create("local", false, false, json!({})).unwrap();
    let default_request = baseline.run(
        &baseline.session("general", true, None, false),
        &RunPins::default(),
    );
    assert!(prompt(&default_request).starts_with("You are Hans, a coding agent."));
    assert!(prompt(&default_request).contains("Use GitHub-flavored Markdown"));
    for (profile, expected, replace) in [
        (
            json!({"productName":"OpenChat"}),
            "You are OpenChat, a coding agent.",
            false,
        ),
        (
            json!({"append":[{"id":"present","text":"APPLICATION_PRESENTATION"}]}),
            "You are Hans, a coding agent.",
            false,
        ),
        (
            json!({"base":{"mode":"replace","text":"You are OpenChat."}}),
            "You are OpenChat.",
            true,
        ),
        (
            json!({"base":{"mode":"replace","text":"You are OpenChat."},"roleOverrides":{"general":"GENERAL_NARRATIVE"},"append":[{"id":"presentation","text":"PRESENTATION: use HTML or Preact islands only on a capable client","roles":["general"]},{"id":"further","text":"SECOND_NARRATIVE"}]}),
            "You are OpenChat.",
            true,
        ),
    ] {
        let f = Fixture::create_with_profile("local", false, false, json!({}), profile.clone())
            .unwrap();
        let session = f.session("general", true, None, false);
        let request = f.run(&session, &RunPins::default());
        let text = prompt(&request);
        assert!(text.starts_with(expected));
        assert_eq!(request["tools"], default_request["tools"]);
        assert_eq!(text.contains("Use GitHub-flavored Markdown"), !replace);
        if replace {
            assert!(!text.contains("You are Hans"));
            assert!(!text.contains("general-purpose coding agent"));
            assert!(text.contains("Host rules (not configurable by authored layers)"));
        }
        assert!(text.contains("not permission grants"));
        assert!(text.contains("before declining"));
        assert!(text.contains("set_capability_active"));
        if profile["append"].is_array() && profile["roleOverrides"].is_object() {
            assert!(text.find("GENERAL_NARRATIVE").unwrap() < text.find("PRESENTATION:").unwrap());
            assert!(text.find("PRESENTATION:").unwrap() < text.find("SECOND_NARRATIVE").unwrap());
            assert_eq!(text.matches("SECOND_NARRATIVE").count(), 1);
            let mode = RunPins::new(vec![], SystemPromptMode::Default);
            let automated = f.run(&session, &mode);
            assert!(!prompt(&automated).contains("GENERAL_NARRATIVE"));
            assert!(prompt(&automated).contains("PRESENTATION:"));
            let plan = f.session("plan", true, Some("OWNER SESSION DATA"), false);
            let request = f.run(&plan, &RunPins::default());
            assert!(!offers(&request, "shell"));
            assert!(!offers(&request, "set_capability_active"));
            assert!(offers(&request, "find_capabilities"));
            assert!(!prompt(&request).contains("set_capability_active"));
            assert!(!prompt(&request).contains("PRESENTATION:"));
            assert!(prompt(&request).contains("OWNER SESSION DATA"));
            assert!(prompt(&request).contains("The current role is read-only"));
            assert_eq!(prompt(&request).matches("SECOND_NARRATIVE").count(), 1);
            f.run(&session, &RunPins::default());
            f.capture.next_text("SYNTHETIC SUMMARY");
            f.agent
                .compact_session(&session, "alice", Some("profile-compact"))
                .unwrap();
            let request = f.run(&session, &RunPins::default());
            assert_eq!(prompt(&request).matches("SECOND_NARRATIVE").count(), 1);
            assert!(prompt(&request).starts_with(expected));
            assert!(request["messages"]
                .to_string()
                .contains("SYNTHETIC SUMMARY"));
        }
    }
}
