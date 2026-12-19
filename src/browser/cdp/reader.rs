//! CDP reader thread and frame writer shared by the client.

use super::framing::{encode_ws_frame, parse_ws_frame, random_mask, WsFrame, MAX_FRAME_BYTES};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

pub type EventCallback = Arc<dyn Fn(&Value) + Send + Sync>;
pub(super) type PendingCalls = Arc<Mutex<HashMap<u64, mpsc::Sender<Result<Value, String>>>>>;

pub(super) struct ReaderState {
    pub(super) pending: PendingCalls,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) on_event: EventCallback,
    /// Separate clone of the socket for RFC 6455 control frames (pong), so a
    /// strict peer never has to time out waiting for a ping reply.
    pub(super) writer: Arc<Mutex<UnixStream>>,
}

impl ReaderState {
    fn fail_pending(&self, message: &str) {
        let senders: Vec<_> = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.drain().map(|(_, sender)| sender).collect()
        };
        for sender in senders {
            let _ = sender.send(Err(message.to_string()));
        }
    }

    fn handle_message(&self, value: Value) {
        if let Some(id) = value.get("id").and_then(Value::as_u64) {
            let sender = {
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                pending.remove(&id)
            };
            if let Some(sender) = sender {
                let outcome = if let Some(error) = value.get("error") {
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("CDP error");
                    Err(format!("browser CDP error: {message}"))
                } else {
                    Ok(value.get("result").cloned().unwrap_or(Value::Null))
                };
                let _ = sender.send(outcome);
            }
            return;
        }
        if value.get("method").is_some() {
            (self.on_event)(&value);
        }
    }

    fn handle_complete_message(&self, payload: &[u8]) {
        let Ok(value) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        self.handle_message(value);
    }

    /// Event callbacks consume untrusted page data. A panic there must not
    /// kill the reader thread and silently strand pending calls: close the
    /// connection and fail everything in flight instead.
    pub(super) fn dispatch_message(&self, payload: &[u8]) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle_complete_message(payload)
        }))
        .is_err()
        {
            self.closed.store(true, Ordering::SeqCst);
            self.fail_pending("browser CDP event handler failed");
        }
    }
}

pub(super) fn write_frame(stream: &Mutex<UnixStream>, frame: &WsFrame) -> Result<(), String> {
    let mask = random_mask()?;
    let encoded = encode_ws_frame(frame, Some(mask))?;
    let mut guard = stream.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .write_all(&encoded)
        .map_err(|_| "browser CDP write failed".to_string())?;
    guard
        .flush()
        .map_err(|_| "browser CDP write failed".to_string())
}

pub(super) fn reader_loop(mut stream: UnixStream, state: Arc<ReaderState>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut fragmented_opcode: Option<u8> = None;
    let mut fragmented_payload: Vec<u8> = Vec::new();
    let mut temp = [0u8; 8192];
    while !state.closed.load(Ordering::SeqCst) {
        match parse_ws_frame(&buffer, true) {
            Ok(Some((frame, consumed))) => {
                buffer.drain(..consumed);
                match frame.opcode {
                    0x1 | 0x2 => {
                        if fragmented_opcode.is_some() {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP protocol error");
                            return;
                        }
                        if frame.fin {
                            if frame.opcode == 0x1 {
                                state.dispatch_message(&frame.payload);
                            }
                        } else {
                            fragmented_opcode = Some(frame.opcode);
                            fragmented_payload = frame.payload;
                        }
                    }
                    0x0 => {
                        let Some(opcode) = fragmented_opcode else {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP protocol error");
                            return;
                        };
                        if fragmented_payload.len() + frame.payload.len() > MAX_FRAME_BYTES {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending("browser CDP message too large");
                            return;
                        }
                        fragmented_payload.extend_from_slice(&frame.payload);
                        if frame.fin {
                            if opcode == 0x1 {
                                state.dispatch_message(&fragmented_payload);
                            }
                            fragmented_opcode = None;
                            fragmented_payload.clear();
                        }
                    }
                    0x8 => {
                        state.closed.store(true, Ordering::SeqCst);
                        state.fail_pending("browser CDP connection closed");
                        return;
                    }
                    0x9 => {
                        let pong = WsFrame {
                            fin: true,
                            opcode: 0xA,
                            payload: frame.payload.clone(),
                        };
                        if let Err(error) = write_frame(&state.writer, &pong) {
                            state.closed.store(true, Ordering::SeqCst);
                            state.fail_pending(&format!("browser CDP pong failed: {error}"));
                            return;
                        }
                    }
                    0xA => {}
                    _ => {}
                }
                continue;
            }
            Ok(None) => {
                if buffer.len() > MAX_FRAME_BYTES + 14 {
                    state.closed.store(true, Ordering::SeqCst);
                    state.fail_pending("browser CDP frame too large");
                    return;
                }
            }
            Err(_) => {
                state.closed.store(true, Ordering::SeqCst);
                state.fail_pending("browser CDP protocol error");
                return;
            }
        }
        match stream.read(&mut temp) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&temp[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    state.closed.store(true, Ordering::SeqCst);
    state.fail_pending("browser CDP connection closed");
}
