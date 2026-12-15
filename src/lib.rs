//! Hans: a multi-user coding agent with kernel-enforced per-user isolation and
//! a confined JavaScript Code Mode.

pub mod agent;
pub mod agents;
pub mod auth;
pub mod automation_events;
pub mod automation_http;
pub mod automation_slash;
pub mod automation_store;
#[cfg(test)]
#[path = "automation_tests.rs"]
pub mod automation_tests;
pub mod automations;
pub mod cgroup;
pub mod codemode;
pub mod commands;
pub mod config;
pub mod cron;
pub mod crypto;
pub mod db;
pub mod function_http;
pub mod function_store;
#[cfg(test)]
#[path = "function_tests.rs"]
pub mod function_tests;
pub mod functions;
pub mod goals;
pub mod http;
pub mod http_path;
pub mod mcp;
pub mod mcp_event_store;
pub mod mcp_events;
pub mod mcp_http;
pub mod mcp_schema;
pub mod provider;
pub mod ratelimit;
pub mod sandbox;
pub mod sso;
pub mod tools;
pub mod update;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
