# Tool gates: permission requests and question forms (issue #56)

Hans can pause a turn before a tool runs and ask the session owner to
approve or deny it, and agents can ask the user structured questions
mid-turn. Both are **off the critical path by default**: with no
`toolGates` config nothing changes.

## Config (`toolGates`)

```jsonc
"toolGates": {
  "enabled": false,          // default false: gate never asks or denies
  "timeoutSecs": 120,        // default 120; integer 10..=240
  "rules": [
    {"agent": "general", "tool": "shell", "actionPattern": "rm -rf", "decision": "ask"},
    {"agent": "*", "tool": "*", "decision": "deny"}
  ]
}
```

- `agent`: a known agent id (`general`, `build`, `plan`) or `"*"`
  (any agent). `tool`: a tool name (including `mcp__*` names) or `"*"`.
- `actionPattern` (optional): plain substring matched against a bounded
  action string derived from the tool arguments — `shell.command`,
  `path` for file tools, `pattern` for `glob`/`grep`, the first 200
  characters of `code.source`, `task.agent`, the full name for `mcp__*`,
  `<tool> <argKey> <value>` for browser tools (so `expression`, `url`,
  `query` and `tabID` can be matched), otherwise the tool name.
- `decision` is required per rule: `"ask"`, `"allow"` or `"deny"`.
  The first matching rule wins; no match means allow.
- Parsing is strict and fail-closed like the rest of `config`: unknown
  keys, wrong types, an out-of-range `timeoutSecs`, an empty/overlong
  `actionPattern`, or an unknown agent id abort startup.

## Permission requests

When the matching rule is `ask`, the turn pauses and a row is inserted
(arguments sealed with the owner's key, capped at 16 KiB). Events:
`permission.asked` / `permission.replied` on the owner's global event
stream (ids + decision only, never arguments) and `permission_asked` /
`permission_replied` on the turn stream. A standing custom rule that
allows without prompting emits `permission.rule_allowed` (ids + tool +
rule id only; see `docs/events.md`). Audit records
`permission.ask` / `permission.reply` with `sessionId:requestId:tool`.

- `GET /api/sessions/:id/permissions` — pending requests, oldest first,
  owner-only. Unreadable session ids answer `404`; a readable session
  owned by someone else answers `403`.
- `POST /api/sessions/:id/permissions/:requestId/reply`
  `{"decision": "allow" | "deny"}` — unknown id `404`, already
  answered/expired `409`, invalid decision `400`.

**Fail-closed default:** a deny, a timeout (`permission denied (timed
out)`), or interrupting the turn (`permission denied (cancelled)`)
all block the tool; the model receives the denial as a tool error it
can react to.

**Plan invariant:** `plan` is read-only. A gate rule can never be
asked for a `plan` write tool — the gate denies immediately without
creating a request, and the existing per-agent allowlist still applies
after any approval, so an approval can never add a tool to an agent.
Code Mode host calls and MCP calls go through the same gate as direct
tool calls. Subagent calls are gated under the subagent's own session
(the owner answers there); there is no inheritance from the parent
session beyond the same config rules.

## Question tool

`question` is offered to `general` and `build` only (never `plan`),
whether or not `toolGates.enabled` is set — it is inert until called,
and the form deadline uses `toolGates.timeoutSecs` (default 120s).
Arguments: `{"question": "...", "fields": [{"id", "label", "type":
"text"|"select"|"multi", "options"?, "required"?}]}` (1..=10 fields;
select/multi require 1..=100 options). The turn pauses; clients learn
the form from the `form_asked` turn event (`formId`, `question`,
`fields`) and answer with
`POST /api/sessions/:id/forms/:formId/reply` `{"answers": {...}}`.
Answers are validated against the stored schema (unknown ids, values
outside `options`, missing required fields → `400`, form stays
pending; already answered/expired → `409`). Valid answers are sealed
and returned to the agent as the tool result. Timeout/interrupt fail
closed (`question timed out` / `question cancelled`). Audit records
`form.ask` / `form.reply` with ids only — never answer text.

`GET /api/sessions/:id/forms` returns the point-in-time owner-session
snapshot `{"data":[{"id","question","fields","createdAt","expiresAt"}]}`
of pending, unexpired forms, oldest first. It returns at most 100 forms
(or an error rather than an incomplete snapshot) and neither reads
answers nor mutates gates. Reconnect clients treat global form events
as refresh hints; the existing reply and expiry validation still
applies. Health advertises `pendingQuestionForms`.

## Owner custom rules and instructions (#64)

On top of this static config, owners manage structured **custom rules**
(`/api/rules`, modes `auto`/`explicit-only`/`ask`/`handoff`) and
per-agent **custom instructions** (`/api/agents/:agentId/instructions`)
that the gate evaluates before asking. Per-tool MCP policy (#63) sits
just before custom rules: pending-review/disabled and `block` tools
hard-deny, and an `ask` tool creates one permission request carrying
the server and tool names even when `toolGates.enabled` is false (a
custom `handoff` still routes away; a custom rule that would also ask
tags the same single request). See [mcp-tools.md](mcp-tools.md).
Full contract (precedence,
`actionPattern` schema, specificity/tie order, the `explicitActions`
client marker, handoffs, standing rules from approvals): see
[policy.md](policy.md). Precedence in short: `plan` read-only and a
static `deny` always win; then custom rules (most specific first,
restrictive mode wins ties); then a static `ask`. Rules never widen an
agent's tool allowlist, network or sandbox access.

## Residual risk

Approval is a user decision, not a security boundary: an approved
command still runs inside the same kernel sandbox (Landlock/seccomp,
per-user UID) as any other tool call, and `sandbox.allowNetwork`
remains the network trust decision. A user who approves without
reading the command gets no extra protection from the gate.
