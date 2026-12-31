use super::*;
static TEST_IMAGE_SLOT: std::sync::Mutex<()> = std::sync::Mutex::new(());
use crate::{config::validate_config, crypto::Crypto};
use image::{codecs::png::PngEncoder, ExtendedColorType, ImageEncoder};
use std::sync::atomic::AtomicBool;

fn retain(store: &Store, session: &str, name: &str, bytes: &[u8]) -> String {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let receipt = store
        .begin_asset_upload(
            "fixture",
            session,
            &nonce,
            crate::db::now_ms(),
            name,
            bytes.len(),
        )
        .unwrap();
    store
        .commit_asset_upload("fixture", session, &receipt.id, name, bytes)
        .unwrap()
}

#[test]
fn real_store_file_only_and_selected_image_are_transient_separate_inputs() {
    let _serial = TEST_IMAGE_SLOT.lock().unwrap();
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("hans-image-turn-{nonce}"));
    std::fs::create_dir(&dir).unwrap();
    let store = Store::open_with_crypto(&dir.join("fixture.sqlite"), Crypto::new([1; 32])).unwrap();
    let session = store
        .create_session("fixture", "Ordinary attachment fixture")
        .unwrap();
    let config_json = json!({
        "secret":"0123456789abcdef", "db":dir.join("unused.sqlite"),
        "users":[{"username":"fixture","passwordHash":"scrypt$16384$abc$def","role":"admin"}],
        "sandbox":{"dataDir":dir.join("sandbox")},
        "providers":{"example":{"type":"openai","baseUrl":"https://example.test","apiKey":"fixture","model":"fixture"}},
        "models":[{"id":"plain","provider":"example"},{"id":"image","provider":"example","inputModalities":["text","image"]}]
    });
    let config = validate_config(&config_json, "fixture").unwrap();
    let registry = ModelRegistry::from_config(&config).unwrap();
    let (_, plain) = registry.resolve_for_user(Some("plain"), "fixture").unwrap();
    let (_, image_provider) = registry.resolve_for_user(Some("image"), "fixture").unwrap();
    let text_file = retain(
        &store,
        &session.id,
        "notes.txt",
        b"ordinary file-only contents",
    );
    let mut png = Vec::new();
    PngEncoder::new(&mut png)
        .write_image(&[20; 16], 2, 2, ExtendedColorType::Rgba8)
        .unwrap();
    let image_file = retain(&store, &session.id, "image.png", &png);
    let base = json!({"messages":[{"role":"user","content":"older"},{"role":"assistant","content":"answer"},{"role":"user","content":"question"}],"tools":[]});
    let file_only = PreparedTurnAssets::prepare(
        &TurnAssetContext {
            store: &store,
            owner: "fixture",
            session: &session.id,
            model: "plain",
            registry: &registry,
            provider: &plain,
        },
        "question",
        &[
            AssetSelection {
                id: text_file.clone(),
                mode: AssetMode::default(),
            },
            AssetSelection {
                id: image_file.clone(),
                mode: AssetMode::FileOnly,
            },
        ],
    )
    .unwrap();
    assert_eq!(
        file_only
            .request(
                &TurnAssetContext {
                    store: &store,
                    owner: "fixture",
                    session: &session.id,
                    model: "plain",
                    registry: &registry,
                    provider: &plain
                },
                base.clone(),
                2
            )
            .unwrap(),
        base
    );
    assert!(file_only
        .metadata()
        .as_array()
        .unwrap()
        .iter()
        .all(|asset| asset["mode"] == "file"));
    let selected = PreparedTurnAssets::prepare(
        &TurnAssetContext {
            store: &store,
            owner: "fixture",
            session: &session.id,
            model: "image",
            registry: &registry,
            provider: &image_provider,
        },
        "question",
        &[
            AssetSelection {
                id: text_file,
                mode: AssetMode::FileOnly,
            },
            AssetSelection {
                id: image_file.clone(),
                mode: AssetMode::Vision,
            },
        ],
    )
    .unwrap();
    let meta = selected.metadata();
    assert_eq!(meta[0]["mode"], "file");
    assert_eq!(meta[1]["mode"], "vision");
    assert!(!meta.to_string().contains("ordinary file-only contents"));
    assert!(!meta.to_string().contains("base64"));
    let request = selected
        .request(
            &TurnAssetContext {
                store: &store,
                owner: "fixture",
                session: &session.id,
                model: "image",
                registry: &registry,
                provider: &image_provider,
            },
            base.clone(),
            2,
        )
        .unwrap();
    assert_eq!(request["messages"][0], base["messages"][0]);
    assert_eq!(request["messages"][1], base["messages"][1]);
    assert_eq!(request["messages"][2]["content"][0]["text"], "question");
    assert_eq!(
        request["messages"][2]["content"].as_array().unwrap().len(),
        2
    );
    assert!(request["messages"][2]["content"][1]["image_url"]["url"]
        .as_str()
        .unwrap()
        .starts_with("data:image/png;base64,"));
    assert_eq!(base["messages"][2]["content"], "question");
    assert_eq!(
        store
            .original_asset("fixture", &session.id, &image_file)
            .unwrap()
            .unwrap()
            .bytes,
        png
    );
    drop(selected);
    drop(file_only);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn actual_agent_selected_turn_only_projects_current_identical_text_for_both_native_adapters() {
    use crate::{agent::Agent, db::Store};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    let _serial = TEST_IMAGE_SLOT.lock().unwrap();
    for (kind, retry) in [("openai", false), ("anthropic", false), ("openai", true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let captures = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let captured = captures.clone();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            for request_index in 0..if retry { 5 } else { 3 } {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("fixture listener: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    data.extend_from_slice(&buf[..n]);
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let length = String::from_utf8_lossy(&data[..end])
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap();
                while data.len() < end + length {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    data.extend_from_slice(&buf[..n]);
                }
                captured
                    .lock()
                    .unwrap()
                    .push(serde_json::from_slice(&data[end..end + length]).unwrap());
                if retry && request_index == 1 {
                    let body = json!({"error":{"code":"context_length_exceeded"}}).to_string();
                    let response=format!("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                    stream.write_all(response.as_bytes()).unwrap();
                    continue;
                }
                let body = if kind == "anthropic" {
                    [json!({"type":"message_start","message":{"usage":{"input_tokens":42}}}),json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"fixture answer"}}),json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":6}}),json!({"type":"message_stop"})].iter().map(|frame|format!("data: {frame}\n\n")).collect::<String>()
                } else {
                    format!(
                        "data: {}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":42,\"completion_tokens\":6}}}}\n\ndata: [DONE]\n\n",
                        json!({"choices":[{"delta":{"content":if retry && request_index==2 {"fixture summary"} else {"fixture answer"}},"finish_reason":"stop"}]})
                    )
                };
                let resp=format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("hans-image-agent-{nonce}"));
        std::fs::create_dir(&dir).unwrap();
        let config=validate_config(&json!({
            "secret":"0123456789abcdef", "db":dir.join("hans.sqlite"),
            "users":[{"username":"fixture","passwordHash":"scrypt$16384$abc$def","role":"admin"}],
            "sandbox":{"runtime":"local","dataDir":dir.join("sandboxes")},
            "providers":{"native":{"type":kind,"baseUrl":url,"apiKey":"fixture","model":"fixture","timeoutMs":3000,"maxTokens":512}},
            "models":[{"id":"vision","provider":"native","inputModalities":["text","image"],"contextLimit":128000}],
            "agent":{"maxSteps":2,"historyMessages":20,"autoCompaction":retry}, "limits":{"messagesPerMinute":1000,"toolCallsPerMinute":1000}
        }),"fixture").unwrap();
        let store = Arc::new(Store::open_with_crypto(&config.db, Crypto::new([1; 32])).unwrap());
        let sandbox = Arc::new(
            crate::sandbox::Sandbox::create(config.sandbox.clone(), None, &mut |_| {}).unwrap(),
        );
        let registry = Arc::new(ModelRegistry::from_config(&config).unwrap());
        let mut agent = Agent::new(
            store.clone(),
            sandbox,
            crate::provider::create_provider(&config.provider),
            config.agent.clone(),
            Arc::new(config.clone()),
            config.limits.clone(),
            Arc::new(crate::ratelimit::RateLimiter::new()),
            Arc::new(crate::mcp::McpManager::new(&config.mcp)),
        );
        agent.set_models(Some(registry));
        let session = store
            .create_session("fixture", "Agent media fixture")
            .unwrap();
        if retry {
            for n in 0..4 {
                for (role, content) in [
                    (
                        "user",
                        format!("ordinary older question {n} {}", "a".repeat(100)),
                    ),
                    ("assistant", format!("ordinary older answer {n}")),
                ] {
                    store
                        .add_message(
                            &session.id,
                            "fixture",
                            crate::db::NewMessage {
                                role,
                                content: &content,
                                ..Default::default()
                            },
                        )
                        .unwrap();
                }
            }
        }
        let file = retain(
            &store,
            &session.id,
            "notes.txt",
            b"ordinary file-only contents",
        );
        let mut png = Vec::new();
        PngEncoder::new(&mut png)
            .write_image(&[45; 16], 2, 2, ExtendedColorType::Rgba8)
            .unwrap();
        let image = retain(&store, &session.id, "image.png", &png);
        let cancel = Arc::new(AtomicBool::new(false));
        agent
            .run_with_model(
                &session,
                "fixture",
                "same question",
                &mut |_| true,
                &cancel,
                None,
                Some("vision".into()),
            )
            .unwrap();
        agent
            .run_with_explicit_assets(
                &session,
                "fixture",
                "same question",
                &mut |_| true,
                &cancel,
                None,
                Some("vision".into()),
                &[
                    AssetSelection {
                        id: file,
                        mode: AssetMode::FileOnly,
                    },
                    AssetSelection {
                        id: image,
                        mode: AssetMode::Vision,
                    },
                ],
            )
            .unwrap();
        agent
            .run_with_model(
                &session,
                "fixture",
                "same question",
                &mut |_| true,
                &cancel,
                None,
                Some("vision".into()),
            )
            .unwrap();
        server.join().unwrap();
        let captured = captures.lock().unwrap();
        assert_eq!(captured.len(), if retry { 5 } else { 3 });
        let image_marker = if kind == "anthropic" {
            "\"type\":\"image\""
        } else {
            "data:image/png;base64,"
        };
        assert!(!captured[0].to_string().contains(image_marker));
        assert_eq!(captured[1].to_string().matches(image_marker).count(), 1);
        assert!(!captured[2].to_string().contains(image_marker));
        if retry {
            assert!(captured[2]["messages"][0]["content"]
                .as_str()
                .unwrap_or_default()
                .starts_with("Summarize this coding-agent conversation."));
            assert_eq!(captured[3].to_string().matches(image_marker).count(), 1);
            assert!(!captured[4].to_string().contains(image_marker));
            assert!(
                store
                    .latest_compaction(&session.id, "fixture")
                    .unwrap()
                    .unwrap()
                    .coverage_verified
            );
        }
        assert!(!captured[1]
            .to_string()
            .contains("ordinary file-only contents"));
        let user_messages = captured[1]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["role"] == "user")
            .collect::<Vec<_>>();
        assert_eq!(user_messages.len(), if retry { 6 } else { 2 });
        assert!(user_messages[..user_messages.len() - 1]
            .iter()
            .all(|row| !row.to_string().contains(image_marker)));
        assert!(user_messages
            .last()
            .unwrap()
            .to_string()
            .contains(image_marker));
        let rows = store.list_messages(&session.id, "fixture", 50).unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row.role == "user" && row.content == "same question")
                .count(),
            3
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.get("assets").is_some()))
                .count(),
            1
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("base64"));
        drop(captured);
        drop(agent);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
