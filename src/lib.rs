//! Hans: a multi-user coding agent with kernel-enforced per-user isolation and
//! a confined JavaScript Code Mode.

/// Outbound HTTP identity for provider and connector requests: they name the
/// agent and version instead of the underlying HTTP library. MCP egress agents
/// are outside this scope and keep ureq's default user agent.
pub const USER_AGENT: &str = concat!("hans/", env!("CARGO_PKG_VERSION"));

mod admin_models;
pub mod admin_providers;
pub mod agent;
pub mod agent_events;
pub mod agent_stream;
pub mod agents;
pub mod app;
mod asset_admission;
mod asset_http;
mod asset_store;
pub mod attachment;
pub mod attachment_http;
pub mod auth;
pub mod automation_code;
pub mod automation_events;
pub mod automation_history;
pub mod automation_http;
mod automation_notify;
pub mod automation_observability;
pub mod automation_observability_http;
pub mod automation_observability_store;
#[cfg(test)]
#[path = "automation_observability_tests.rs"]
pub mod automation_observability_tests;
pub mod automation_slash;
pub mod automation_store;
#[cfg(test)]
#[path = "automation_tests.rs"]
pub mod automation_tests;
pub mod automations;
pub mod browser;
pub mod browser_http;
mod browser_paths;
mod browser_profile_dirs;
pub(crate) mod browser_reap;
pub mod browser_sandbox;
pub mod capability_defaults;
pub mod capability_store;
pub mod cgroup;
pub mod codemode;
pub mod commands;
pub mod compact_http;
pub mod compaction_store;
pub mod config;
pub mod config_attachments;
pub mod config_browser;
pub mod config_http;
pub mod config_mcp;
pub mod config_plugins;
pub mod config_retention;
pub mod config_store;
pub mod cron;
pub mod crypto;
pub mod db;
pub mod decide;
pub(crate) mod durable_text_http;
pub mod events;
pub mod events_http;
pub mod fork_store;
pub mod function_http;
pub mod function_store;
#[cfg(test)]
#[path = "function_tests.rs"]
pub mod function_tests;
pub mod functions;
pub mod gate_http;
pub mod gate_store;
pub mod gates;
pub mod goals;
pub mod http;
pub(crate) mod http_io;
pub mod http_path;
#[cfg(test)]
mod instruction_provider_tests;
pub mod instruction_state;
pub mod jobs;
pub mod jobs_http;
pub(crate) mod json_diff;
pub mod kv_store;
#[cfg(test)]
#[path = "kv_tests.rs"]
pub mod kv_tests;
pub mod mcp;
pub mod mcp_admin;
pub mod mcp_config_write;
pub mod mcp_echo;
// Foundation APIs for issue #103's second (HTTP) unit. Several helpers are
// intentionally unused until those routes land; keep them without noise.
mod image_rendition;
#[allow(dead_code)]
pub(crate) mod mcp_egress;
pub mod mcp_errors;
pub mod mcp_event_store;
pub mod mcp_events;
pub mod mcp_http;
pub(crate) mod mcp_http_shared;
pub(crate) mod mcp_operator_handover;
pub mod mcp_policy_gate;
pub mod mcp_policy_http;
pub mod mcp_policy_store;
pub mod mcp_proposal_http;
pub mod mcp_proposals;
pub mod mcp_schema;
pub mod mcp_subset;
pub(crate) mod message_http;
pub mod models;
pub mod models_http;
pub mod pause_http;
pub mod plugin_http;
pub mod plugin_session;
pub mod plugin_state;
pub mod plugins;
pub mod policy_http;
pub mod policy_store;
mod prepared_turn_assets;
pub mod prompt_profile;
pub mod prompt_variants;
pub mod provider;
pub mod provider_config;
mod provider_error;
pub mod provider_opencode;
pub mod provider_status;
pub mod provider_stream;
mod provider_vision_wire;
pub mod psycho_plugin;
pub(crate) mod psycho_plugin_host;
pub mod queue_http;
pub mod queue_receipt_store;
pub mod queue_run_store;
pub mod queue_store;
pub mod ratelimit;
pub mod retention;
pub mod retention_audit;
pub mod retention_cli;
pub mod retention_sessions;
pub mod run_pins;
pub mod runtime_capability;
pub mod runtime_capability_catalog;
mod runtime_capability_dispatch_store;
mod runtime_capability_fork;
mod runtime_capability_http;
pub mod runtime_capability_privacy;
#[cfg(test)]
mod runtime_capability_provider_tests;
pub mod runtime_capability_selection_api;
pub mod runtime_capability_snapshot;
pub mod runtime_capability_tools;
pub mod sandbox;
mod sandbox_uid;
pub mod search_http;
pub mod session_http;
pub mod session_prompt;
pub mod session_store;
pub mod sso;
pub mod storage_host;
pub mod storage_http;
pub mod tools;
mod transcript_http;
mod transcript_privacy;
mod transcript_projection;
pub mod turn_stream;
pub mod update;
pub mod user_directory;
pub mod user_mcp_http;
#[allow(dead_code)]
pub(crate) mod user_mcp_store;
mod user_wipe;
pub mod users_admin;
pub mod users_http;
pub mod virtual_model;
pub mod virtual_model_store;
pub mod workspaces_http;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
