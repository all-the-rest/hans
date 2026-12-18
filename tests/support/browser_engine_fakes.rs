//! Minimal fake CDP peer for `tests/browser_engine.rs`: a WebSocket handshake
//! and a handful of CDP methods over `AF_UNIX`, with no Chromium/Node/network.

use hans::browser::cdp::{encode_ws_frame, parse_ws_frame, websocket_accept, WsFrame};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct FakeState {
    calls: Mutex<Vec<String>>,
    pub nodes: Mutex<Vec<Value>>,
    pub redirect_to_file: AtomicBool,
}

impl FakeState {
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            nodes: Mutex::new(vec![
                json!({"nodeId": "1", "role": {"value": "RootWebArea"}, "name": {"value": "Example page"}, "childIds": ["2"]}),
                json!({"nodeId": "2", "role": {"value": "button"}, "name": {"value": "Submit"}}),
            ]),
            redirect_to_file: AtomicBool::new(false),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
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
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let head = read_http_head(&mut stream);
    let key = head
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, value)| value.trim())
        })
        .unwrap_or("");
    let accept = websocket_accept(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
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
                state.calls.lock().unwrap().push(method.clone());
                let result = match method.as_str() {
                    "Target.createTarget" => {
                        let n = state.calls.lock().unwrap().len();
                        json!({"targetId": format!("target-{n}")})
                    }
                    "Target.attachToTarget" => json!({"sessionId": "flat-1"}),
                    "Page.navigate" => {
                        let url = request
                            .pointer("/params/url")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if state.redirect_to_file.load(Ordering::Relaxed) {
                            json!({"url": "file:///etc/passwd"})
                        } else {
                            json!({"url": url})
                        }
                    }
                    "Accessibility.getFullAXTree" => {
                        json!({"nodes": state.nodes.lock().unwrap().clone()})
                    }
                    "Runtime.evaluate" => {
                        let expression = request
                            .pointer("/params/expression")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if expression.contains("console.log") {
                            send_frame(
                                &mut stream,
                                &json!({"method": "Runtime.consoleAPICalled", "params": {
                                    "type": "log", "args": [{"value": "console marker"}]
                                }}),
                            );
                        }
                        json!({"result": {"type": "string", "value": expression}})
                    }
                    _ => json!({}),
                };
                send_frame(&mut stream, &json!({"id": id, "result": result}));
                if method == "Page.navigate" {
                    send_frame(
                        &mut stream,
                        &json!({"method": "Network.requestWillBeSent", "params": {"request": {
                            "method": "GET", "url": "http://example.com/a"
                        }}}),
                    );
                    send_frame(
                        &mut stream,
                        &json!({"method": "Network.responseReceived", "params": {"response": {
                            "status": 200, "url": "http://example.com/a"
                        }}}),
                    );
                }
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

pub fn spawn_server(path: &Path, state: Arc<FakeState>) {
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let state = state.clone();
            std::thread::spawn(move || handle_conn(stream, state));
        }
    });
}

/// A CDP peer that stalls the first `Target.createTarget` request so a call
/// is held inside `execute_cdp` (several bounded CDP roundtrips) while other
/// users must still be able to proceed.
pub fn spawn_stalling_server(
    path: &Path,
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<AtomicBool>,
) {
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let gate = gate.clone();
            let entered = entered.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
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
                let mut stalled = false;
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
                            let Ok(request) = serde_json::from_slice::<Value>(&frame.payload)
                            else {
                                continue;
                            };
                            let id = request.get("id").cloned().unwrap_or(Value::Null);
                            let method = request
                                .get("method")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if method == "Target.createTarget" && !stalled {
                                stalled = true;
                                entered.store(true, Ordering::SeqCst);
                                let (lock, condvar) = &*gate;
                                let mut released = lock.lock().unwrap();
                                while !*released {
                                    released = condvar.wait(released).unwrap();
                                }
                                drop(released);
                            }
                            send_frame(&mut stream, &json!({"id": id, "result": {}}));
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
            });
        }
    });
}
