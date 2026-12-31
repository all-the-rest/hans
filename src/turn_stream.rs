//! Turn SSE streaming extracted from `http.rs` (ratchet headroom). Bodies are
//! moved verbatim; only module and visibility changed.

use crate::agent::Agent;
use crate::db::{NewMessage, Session};
use crate::http::{App, HttpError};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Commands use the exact SSE framing of a message turn, but no session lock:
/// they never run the model and only touch plugin state and the note transcript.
pub(crate) fn stream_command(
    app: &App,
    stream: &mut TcpStream,
    session: &Session,
    username: &str,
    name: &str,
    arguments: &str,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    // The invocation itself is part of the transcript, rendered as the
    // user's command input (and never sent to the model).
    let invocation = if arguments.is_empty() {
        format!("/{name}")
    } else {
        format!("/{name} {arguments}")
    };
    app.store
        .add_message(
            &session.id,
            username,
            NewMessage {
                role: "command",
                content: &invocation,
                ..Default::default()
            },
        )
        .map_err(|e| HttpError::new(500, e))?;

    let mut out = stream
        .try_clone()
        .map_err(|e| HttpError::new(500, e.to_string()))?;
    let mut headers = String::from(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream; charset=utf-8\r\ncache-control: no-store, no-transform\r\nconnection: keep-alive\r\nx-accel-buffering: no\r\nx-content-type-options: nosniff\r\n",
    );
    if let Some(cookie) = cookie {
        headers.push_str(&format!("set-cookie: {cookie}\r\n"));
    }
    headers.push_str(&crate::http::cors_headers());
    headers.push_str("\r\n: hans stream\n\n");
    out.write_all(headers.as_bytes())
        .map_err(|e| HttpError::new(500, e.to_string()))?;

    let mut emit = |event: &Value| -> bool {
        let line = format!("data: {event}\n\n");
        out.write_all(line.as_bytes()).is_ok()
    };
    let result = {
        let mut ctx = crate::commands::CommandContext {
            store: &app.store,
            sandbox: &app.sandbox,
            session,
            username,
            automation: Some(app.automation.clone()),
            plugins: Some(&app.plugins),
            queue_max_depth: app.config.queue_max_depth,
            emit: &mut emit,
        };
        crate::commands::run(&mut ctx, name, arguments)
    };
    if let Err(error) = result {
        let message = error.replace('"', "'");
        let _ = emit(&json!({"type": "error", "message": message}));
    }
    let _ = emit(&json!({"type": "done"}));
    let _ = out.shutdown(Shutdown::Read);
    let _ = out.flush();
    Ok(())
}

struct SessionLock<'a> {
    agent: &'a Agent,
    session_id: &'a str,
    token: u64,
    cancel: Arc<AtomicBool>,
}

impl Drop for SessionLock<'_> {
    fn drop(&mut self) {
        self.agent.end_turn(self.session_id, &self.cancel);
        self.agent.clear_turn_explicit(self.session_id);
        self.agent.release(self.session_id, self.token);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_messages(
    app: &App,
    stream: &mut TcpStream,
    session: &Session,
    username: &str,
    content: &str,
    model_override: Option<String>,
    assets: &[crate::prepared_turn_assets::AssetSelection],
    lock: u64,
    cancel: Arc<AtomicBool>,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    let _lock = SessionLock {
        agent: &app.agent,
        session_id: &session.id,
        token: lock,
        cancel: cancel.clone(),
    };
    let mut out = stream
        .try_clone()
        .map_err(|e| HttpError::new(500, e.to_string()))?;
    let done = Arc::new(AtomicBool::new(false));

    let mut watch = stream
        .try_clone()
        .map_err(|e| HttpError::new(500, e.to_string()))?;
    let watch_cancel = cancel.clone();
    let watch_done = done.clone();
    std::thread::spawn(move || {
        // The cloned socket shares the connection's read timeout (30 s,
        // set for request parsing) and may be non-blocking on macOS/BSD
        // (inherited from the listener): clear both so this watcher blocks
        // until the client actually disconnects instead of cancelling a
        // healthy long turn on the first WouldBlock/timeout.
        let _ = watch.set_nonblocking(false);
        let _ = watch.set_read_timeout(None);
        let mut buffer = [0u8; 256];
        loop {
            match watch.read(&mut buffer) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            }
        }
        if !watch_done.load(Ordering::Relaxed) {
            watch_cancel.store(true, Ordering::Relaxed);
        }
    });

    let mut headers = String::from(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream; charset=utf-8\r\ncache-control: no-store, no-transform\r\nconnection: keep-alive\r\nx-accel-buffering: no\r\nx-content-type-options: nosniff\r\n",
    );
    if let Some(cookie) = cookie {
        headers.push_str(&format!("set-cookie: {cookie}\r\n"));
    }
    headers.push_str(&crate::http::cors_headers());
    headers.push_str("\r\n: hans stream\n\n");
    out.write_all(headers.as_bytes())
        .map_err(|e| HttpError::new(500, e.to_string()))?;

    // Terminal-frame ownership stays in this orchestrator: the agent's
    // `done` frame is held back until the after-turn plugin hooks (including
    // the goal's automatic verification) have emitted their frames, so a
    // client that stops at `done` sees everything.
    let mut terminal: Option<Value> = None;
    let outcome = {
        let mut emit = |event: &Value| -> bool {
            if event["type"] == "done" {
                terminal = Some(event.clone());
                return true;
            }
            let line = format!("data: {event}\n\n");
            out.write_all(line.as_bytes()).is_ok()
        };
        let run = if assets.is_empty() {
            app.agent.run_with_model(
                session,
                username,
                content,
                &mut emit,
                &cancel,
                Some(lock),
                model_override,
            )
        } else {
            app.agent.run_with_explicit_assets(
                session,
                username,
                content,
                &mut emit,
                &cancel,
                Some(lock),
                model_override,
                assets,
            )
        };
        match run {
            Ok(_) => {
                // Every plugin error is a note in the transcript, never a
                // failed stream.
                for note in app.plugins.after_turn(
                    &app.store,
                    &app.sandbox,
                    session,
                    &mut emit,
                    app.config.queue_max_depth,
                    Some(cancel.clone()),
                ) {
                    let _ = crate::plugin_session::emit_note(
                        &app.store, session, username, &note, &mut emit,
                    );
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    };
    if let Some(done) = terminal {
        let line = format!("data: {done}\n\n");
        let _ = out.write_all(line.as_bytes());
    }
    if let Err(error) = outcome {
        if !cancel.load(Ordering::Relaxed) {
            let message = error.replace('"', "'");
            let line = format!("data: {}\n\n", json!({"type": "error", "message": message}));
            let _ = out.write_all(line.as_bytes());
        }
    }
    done.store(true, Ordering::Relaxed);
    let _ = out.shutdown(Shutdown::Read);
    let _ = out.flush();
    Ok(())
}
