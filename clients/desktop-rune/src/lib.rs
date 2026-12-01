//! Shared model, view and polling for the Hans Rune clients.
//!
//! The desktop binary (`src/main.rs`) and the wasm32 web client
//! (`clients/web-rune`) both use this crate. It contains the session model,
//! the tree/transcript view and the refresh logic; only the API transport is
//! platform-specific and supplied through the [`HansApi`] trait. No environment
//! variables, processes or HTTP clients are read here.
//!
//! The implementation is split into small modules; everything used by the two
//! binaries is re-exported here so their imports stay unchanged.

#![forbid(unsafe_code)]

mod apps;
mod blocks;
mod model;
mod question;
mod state;
mod transcript;
mod view;

#[cfg(test)]
mod tests_fixture;
#[cfg(test)]
mod tests_model;
#[cfg(test)]
mod tests_state;
#[cfg(test)]
mod tests_view;

pub use model::{
    ApiUpdate, HansApi, Message, ServerProfile, SessionDetail, SessionSummary, ToolCall,
    UpdateQueue, valid_server_url,
};
#[cfg(not(target_arch = "wasm32"))]
pub use model::{load_profiles, save_profiles};
pub use state::State;
pub use transcript::{Kind, Line, Row, build_rows, to_blocks, to_lines};
pub use view::{app_spec, view};
