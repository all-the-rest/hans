//! Minimal Chrome DevTools Protocol WebSocket client over an `AF_UNIX`
//! socket. No TCP loopback, no external WebSocket crate, no auto-discovery:
//! in socket mode the caller always supplies the derived socket path of the
//! per-user profile; the default pipe transport uses the helper's stdio fds.
//!
//! Split by concern: `connect` (bounded non-blocking connect), `framing`
//! (RFC 6455), `peer` (`lstat` + `SO_PEERCRED`), `reader` (reader
//! thread/writer) and `client` (handshake + request API).

mod client;
mod connect;
mod framing;
mod peer;
mod reader;

pub use client::{CdpClient, EventWait};
pub use framing::{encode_ws_frame, parse_ws_frame, websocket_accept, WsFrame};
pub use reader::EventCallback;
