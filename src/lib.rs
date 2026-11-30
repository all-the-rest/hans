//! Hans: a multi-user coding agent with kernel-enforced per-user isolation and
//! a confined JavaScript Code Mode.

pub mod agent;
pub mod auth;
pub mod codemode;
pub mod config;
pub mod db;
pub mod http;
pub mod provider;
pub mod sandbox;
pub mod tools;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
