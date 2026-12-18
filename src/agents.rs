//! Built-in agent definitions.
//!
//! A session stores only the agent id. The prompt and the tool allowlist live
//! here, so an unknown id can never silently gain permissions and existing
//! sessions keep working when the definitions evolve.

use serde::Serialize;

/// Tools that can modify the workspace or run arbitrary commands.
pub const WRITE_TOOLS: &[&str] = &["shell", "write_file", "edit_file", "code"];

pub const READ_TOOLS: &[&str] = &["read_file", "list_files", "glob", "grep"];

pub const ALL_TOOLS: &[&str] = &[
    "shell",
    "read_file",
    "write_file",
    "edit_file",
    "list_files",
    "glob",
    "grep",
    "code",
    // Session-level helper, wired in agent.rs; never exposed in Code Mode.
    "rename_session",
    // Prepares an in-memory MCP configuration proposal for explicit
    // owner/admin confirmation; never writes configuration itself and is
    // never offered to the read-only `plan` agent.
    "mcp_config_propose",
    // No-op tool that renders typed widgets in every client. No sandbox access.
    "ui",
];

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSpec {
    pub id: &'static str,
    pub description: &'static str,
    /// Extra instructions appended to the shared base prompt.
    pub prompt: &'static str,
    /// Tools this agent may call. The `task` tool is added separately when the
    /// depth limit allows spawning.
    pub tools: &'static [&'static str],
    pub can_spawn: bool,
}

pub const AGENTS: &[AgentSpec] = &[
    AgentSpec {
        id: "general",
        description: "General-purpose coding agent with the full tool set.",
        prompt: "You are a general-purpose coding agent. Prefer the simplest path that \
                 verifiably works, and report what you actually observed.",
        tools: ALL_TOOLS,
        can_spawn: true,
    },
    AgentSpec {
        id: "build",
        description: "Implementation-focused agent: edit, run and verify.",
        prompt: "You are an implementation agent. Make the change, then prove it with a \
                 command or a test. Never stop at a plan when the task asks for code; \
                 but do not make unrelated changes.",
        tools: ALL_TOOLS,
        can_spawn: true,
    },
    AgentSpec {
        id: "plan",
        description: "Read-only planning agent: inspect and propose, never modify.",
        prompt: "You are a planning agent. You can read files, list directories, glob \
                 paths and grep contents but you cannot run commands, write files, \
                 rename sessions or spawn commands. Inspect the \
                 workspace, identify the smallest safe change set, and report a concrete \
                 plan with file paths and verification steps. State clearly that you did \
                 not modify anything.",
        tools: READ_TOOLS,
        can_spawn: false,
    },
];

pub fn default_agent() -> &'static AgentSpec {
    &AGENTS[0]
}

pub fn find(id: &str) -> Option<&'static AgentSpec> {
    AGENTS.iter().find(|agent| agent.id == id)
}

pub fn is_valid(id: &str) -> bool {
    find(id).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_consistent() {
        assert!(is_valid("general"));
        assert!(is_valid("build"));
        assert!(is_valid("plan"));
        assert!(!is_valid("root"));
        assert_eq!(default_agent().id, "general");
        for agent in AGENTS {
            assert!(!agent.description.is_empty());
            assert!(!agent.prompt.is_empty());
            assert!(!agent.tools.is_empty());
            for tool in agent.tools {
                assert!(
                    ALL_TOOLS.contains(tool),
                    "{} lists unknown tool {tool}",
                    agent.id
                );
            }
        }
    }

    #[test]
    fn plan_cannot_write_or_execute() {
        let plan = find("plan").unwrap();
        for tool in WRITE_TOOLS {
            assert!(!plan.tools.contains(tool), "plan must not get {tool}");
        }
        assert!(!plan.can_spawn, "plan must not delegate write work");
    }
}
