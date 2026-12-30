use super::*;

pub(super) struct FakeState {
    calls: Mutex<Vec<(String, Value)>>,
    pub(super) scrubbed: AtomicBool,
    pub(super) prepare_mode: AtomicU64,
    pub(super) verify_ok: AtomicBool,
    pub(super) delay_next: AtomicBool,
    pub(super) delayed: AtomicBool,
    pub(super) release_capture: AtomicBool,
}

impl FakeState {
    pub(super) fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            scrubbed: AtomicBool::new(false),
            prepare_mode: AtomicU64::new(0),
            verify_ok: AtomicBool::new(true),
            delay_next: AtomicBool::new(false),
            delayed: AtomicBool::new(false),
            release_capture: AtomicBool::new(false),
        }
    }
    pub(super) fn methods(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(method, _)| method.clone())
            .collect()
    }
    pub(super) fn params(&self, method: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name == method)
            .map(|(_, params)| params.clone())
            .collect()
    }
}

fn read_http_head(stream: &mut UnixStream) -> String {
    let mut data = Vec::new();
    let mut byte = [0u8; 1];
    while !data.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) != 1 {
            break;
        }
        data.push(byte[0]);
        if data.len() > 16 * 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn send_frame(stream: &mut UnixStream, value: &Value) {
    let frame = WsFrame {
        fin: true,
        opcode: 0x1,
        payload: value.to_string().into_bytes(),
    };
    let _ = stream.write_all(&encode_ws_frame(&frame, None).unwrap());
    let _ = stream.flush();
}

fn handle_conn(mut stream: UnixStream, state: Arc<FakeState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let head = read_http_head(&mut stream);
    let key = head
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, value)| value.trim())
        })
        .unwrap_or("");
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(key)
    );
    if stream.write_all(response.as_bytes()).is_err() {
        return;
    }
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match parse_ws_frame(&buffer, false) {
            Ok(Some((frame, used))) => {
                buffer.drain(..used);
                if frame.opcode == 0x8 {
                    break;
                }
                if frame.opcode != 0x1 {
                    continue;
                }
                let Ok(request) = serde_json::from_slice::<Value>(&frame.payload) else {
                    continue;
                };
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let params = request.get("params").cloned().unwrap_or(json!({}));
                let result = match method.as_str() {
                    "Target.createTarget" => json!({"targetId": "target-92"}),
                    "Target.attachToTarget" => json!({"sessionId": "flat-92"}),
                    "Page.getFrameTree" => json!({"frameTree": {"frame": {"id": "frame-92"}}}),
                    "Page.createIsolatedWorld" => json!({"executionContextId": 42}),
                    "Runtime.evaluate" => {
                        let expression = params
                            .get("expression")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if expression.contains("data-hans-scrub") {
                            state.scrubbed.store(true, Ordering::SeqCst);
                            match state.prepare_mode.load(Ordering::SeqCst) {
                                1 => json!({"result": {"type": "boolean", "value": false}}),
                                2 => {
                                    json!({"exceptionDetails": {"text": "synthetic exception"}, "result": {"type": "boolean", "value": true}})
                                }
                                3 => json!({"result": {"type": "object"}}),
                                _ => json!({"result": {"type": "boolean", "value": true}}),
                            }
                        } else if expression.contains("__hansPreviewGuard") {
                            json!({"result": {"type": "boolean", "value": state.verify_ok.load(Ordering::SeqCst)}})
                        } else {
                            json!({"result": {"type": "boolean", "value": true}})
                        }
                    }
                    "Page.captureScreenshot" => {
                        if state.delay_next.swap(false, Ordering::SeqCst) {
                            state.delayed.store(true, Ordering::SeqCst);
                            let until = std::time::Instant::now() + Duration::from_secs(2);
                            while !state.release_capture.load(Ordering::SeqCst)
                                && std::time::Instant::now() < until
                            {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                        // A screenshot taken before the scrub script is
                        // deliberately polluted with the form-value marker.
                        // The bytes are a marker stream with a real SOF0
                        // header (640x360): CDP returns no dimensions, so
                        // metadata must come from the JPEG itself (#160).
                        let mut jpeg = vec![
                            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 8, 0x01, 0x68, 0x02, 0x80, 1, 1,
                            0x11, 0,
                        ];
                        if !state.scrubbed.load(Ordering::SeqCst) {
                            jpeg.extend_from_slice(SECRET.as_bytes());
                        }
                        jpeg.extend_from_slice(&[0xFF, 0xD9]);
                        json!({"data": base64::engine::general_purpose::STANDARD.encode(&jpeg)})
                    }
                    _ => json!({}),
                };
                state
                    .calls
                    .lock()
                    .unwrap()
                    .push((method.clone(), params.clone()));
                send_frame(&mut stream, &json!({"id": id, "result": result}));
                continue;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

pub(super) fn spawn_server(path: &Path, state: Arc<FakeState>) {
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let state = state.clone();
            std::thread::spawn(move || handle_conn(stream, state));
        }
    });
}

pub(super) struct FakeSource {
    pub(super) socket: PathBuf,
    pub(super) starts: Mutex<Vec<(String, String)>>,
}

impl ProfileSource for FakeSource {
    fn ensure_ready(
        &self,
        username: &str,
        session_id: &str,
        _args: &[String],
    ) -> Result<ResolvedProfile, String> {
        self.starts
            .lock()
            .unwrap()
            .push((username.to_string(), session_id.to_string()));
        Ok(ResolvedProfile {
            socket_path: self.socket.clone(),
            expected_peer_uid: unsafe { libc::geteuid() },
            state: EngineState::Ready,
        })
    }
    fn touch(&self, _username: &str, _session_id: &str) {}
    fn stop(&self, _username: &str) -> Result<bool, String> {
        Ok(true)
    }
    fn remove_user(&self, _username: &str) -> Result<(), String> {
        Ok(())
    }
    fn stop_all(&self) -> usize {
        0
    }
}
