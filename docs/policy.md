# Owner policy: custom instructions, custom rules and handoffs (issue #64)

Two owner-managed layers sit on top of the #56 permission gate:

- **Custom instructions** — per-user, per-agent free text appended to the
  built-in system prompt.
- **Custom rules** — structured per-action boundaries the gate evaluates
  before asking: `auto`, `explicit-only`, `ask`, `handoff`.

Both are owner-scoped rows in the shared SQLite database, sealed at rest
with the owner's key (AEAD associated data = username, as everywhere
else). Foreign ids answer `404`, never `403`. Audit records ids and
outcomes only — never instruction bodies, rule patterns, notes or
handoff detail.

## Precedence stack

Highest first; lower layers can never widen higher ones:

1. **Safety / built-in policy** — sandbox (Landlock/seccomp, per-user
   UID), agent tool allowlists, `plan` read-only, Code Mode confinement.
2. **Static `toolGates` deny** — an operator-configured `deny` decision
   blocks the call regardless of any custom rule.
3. **Custom rules** (owner-written, this document) — evaluated most
   specific first (below).
4. **Static `toolGates` ask** — an owner `auto` rule therefore proceeds
   without a prompt where static config alone would ask; a static
   `deny` still wins over every rule.
5. **Custom instructions** — prompt text only; they never grant tools,
   network or sandbox access and never change any gate outcome.

`plan` write tools are denied before rules are evaluated
(`tool '…' is not available to the plan agent`), and the per-agent
allowlist still applies after any approval, so neither layer can give
an agent a tool it does not already have.

Model-family prompt guidance (#104, `docs/providers.md`) is prompt text
appended below the built-in system prompt and agent addendum; like custom
instructions it never widens tools, permissions, network or sandbox access.

## Custom instructions

`GET/PUT /api/agents/:agentId/instructions` (owner only; `:agentId` is a
built-in registry id from `src/agents.rs` — an unknown id answers `400`):

- `GET` returns `{"instructions": "…", "agent": "general"}`; unset
  instructions return `""`.
- `PUT {"instructions": "…"}` stores the text (empty/blank clears it)
  and returns the stored text. The body is strict: `instructions` must
  be the only key and a string of at most **8000 characters**; anything
  else answers `400`.

Effective instructions are appended **after the built-in system prompt
and before the session-goal block**, for sessions whose `agent` matches,
under the session owner's username (subagent sessions carry their own
agent id, so the same username+agent lookup applies there):

> Owner custom instructions for agent 'general' (standing preferences
> from the session owner; they never override the sandbox rules, tool
> policy or this system prompt): …

Built-ins and safety always win: instructions are prompt text, not a
policy override, and they never widen tool allowlists.

## Custom rules

`GET/POST /api/rules`, `GET/PATCH/DELETE /api/rules/:id` (owner only;
foreign/unknown ids `404`). A rule is:

```json
{
  "actionPattern": {"tool": "shell", "resource": "*rm -rf*"},
  "mode": "auto",
  "note": "optional free text, at most 1000 characters"
}
```

- `mode` is one of `auto` | `explicit-only` | `ask` | `handoff`.
- `PATCH` updates any subset of `actionPattern`/`mode`/`note`
  (`note: null` clears it); at least one field is required. Unknown
  keys and wrong types answer `400` everywhere. Owners are limited to
  500 rules.
- `DELETE` answers `200 {"ok": true}`.

### `actionPattern` schema

A strict JSON object with optional string keys `tool`, `server`,
`resource` (each at most 128 characters for names, 512 for `resource`;
names contain no whitespace):

- At least one of `tool`/`server` is required. `server` requires
  `tool` (a bare server name is not a pattern).
- `tool` matches the tool name exactly; for MCP tools it also matches
  the bare tool name (`mcp__<server>__<tool>`), so `{"tool": "read"}` and
  `{"server": "web", "tool": "read"}` address the same or a narrower set.
- `server` + `tool` together match only that MCP server's tool.
- `resource` is a shell-style glob (`*` = any run including `/`,
  `?` = one character, `\*`/`\?`/`\\` literal; whole-string,
  case-sensitive) matched against the resource string derived from the
  tool arguments: the first string among `path`, `command`, `url`,
  `pattern`, otherwise the shared gate action string (the `code`
  source preview, the MCP full name, … — see `src/gates.rs`).

### Evaluation order

Rules are evaluated in the gate *before* any permission request opens
(and after the `plan`/static-`deny` hard limits above). Among matching
rules the winner is deterministic:

1. **Most specific first.** Specificity = `server` 4 + `tool` 2 +
   `resource` 1, so server+tool+resource (7) > server+tool (6) >
   tool+resource (3) > tool (2).
2. **Restrictive mode wins ties** (there is no deny mode):
   `handoff` > `ask` > `explicit-only` > `auto`.
3. Rule id ascending as the final deterministic tie-break.

### Modes

- **`auto`** — the call proceeds without asking, audited as
  `rule.outcome` with `<ruleId>:auto:allowed:<tool>`. It proceeds only
  to the existing allowlist/sandbox checks; it grants nothing. The owner
  event stream publishes `permission.rule_allowed` (`sessionId`, `tool`,
  `ruleId`, optional `server`; ids only — never arguments or output) so
  clients can distinguish a rule-allowed call from a manual approval.
- **`explicit-only`** — proceeds only when the current turn carried the
  client marker (below). Without a marker it behaves exactly like
  `ask`: the owner gets a #56 permission request and can approve.
- **`ask`** — opens a #56 permission request whose sealed detail also
  carries the `ruleId`; audit records `rule.outcome …:ask` plus the
  usual `permission.ask`/`permission.reply`.
- **`handoff`** — the tool does **not** run. A persisted handoff item is
  created (below), a `handoff_requested` turn event and a
  `handoff.requested` global event (ids only) are emitted, and the tool
  result handed to the model is
  `handed off to the session owner (handoff <id>); tool not executed` —
  a surfaced hand-off, not a bare error.

Rules are evaluated even when `toolGates.enabled` is false: creating a
rule is the owner's explicit opt-in. With no matching rule and
`toolGates` disabled, behaviour is unchanged.

### The `explicit-only` marker contract

Detection is **never** from user message text, model output or tool
arguments. The client sets a dedicated field on the single turn:

```json
POST /api/sessions/:id/messages
{"content": "…", "explicitActions": ["shell", "web:read"]}
```

- `explicitActions` is an optional array of at most 20 non-empty
  whitespace-free strings (at most 128 characters each); any other
  shape answers `400` before the turn starts.
- A marker matches a rule when it equals the full tool name
  (`shell`, `mcp__web__read`), the pattern's bare `tool`, or
  `server:tool` (`web:read`).
- Markers are scoped to that one top-level turn: they are held in
  per-session turn state, apply to direct and Code Mode host calls of
  that turn, never to subagent sessions (different session id), and are
  cleared when the turn ends — including on error or cancel. They are
  not persisted and never appear in the transcript.

## Handoffs

`GET /api/sessions/:id/handoffs` (owner only; foreign/unknown session
`404`) lists the session's items oldest first:
`{id, sessionId, ruleId, tool, status, detail, createdAt, handledAt}`,
where `detail` is the sealed `{tool, resource}` pair. Status starts
`pending`; `PATCH /api/sessions/:id/handoffs/:handoffId`
`{"status": "handled"}` marks it handled (strict body; already-handled
or unknown ids `404`). Handoffs cascade with their session.

## Standing rules from approvals

Replying to a permission request may carry the optional strict boolean
`allowAsRule`:

```json
POST /api/sessions/:id/permissions/:requestId/reply
{"decision": "allow", "allowAsRule": true}
```

Only with `decision: "allow"` (otherwise `400`, as for a non-boolean
flag or unknown keys). The server derives an `auto` rule from the
stored request — MCP tool → `server`+`tool`, otherwise `tool`, plus the
exact resource (glob-escaped, included when at most 256 characters) —
persists it sealed, audits `rule.create` with `<ruleId>:<requestId>`,
and returns it verbatim in the reply (`{"id", "decision", "rule": {…}}`)
so the UI can show it and the owner can edit/delete it via `/api/rules`.
The next matching call is then auto-allowed (audited with the rule id).
Replying without the flag keeps the #56 behaviour unchanged. No rule
is created (and no `resource: None` widening occurs) when the raw
resource is empty or longer than 256 characters, or when the approved
tool is `code` (its resource is truncated in the gate action string,
so an exact-resource rule cannot be derived safely).

## Storage, rotation and cleanup

Three tables (`agent_instructions`, `custom_rules`, `handoff_items`)
are registered in the `Store` schema creation, in the `hans keys
rotate` rekey transaction (instructions, rule payloads and handoff
details are re-encrypted in the same transaction as sessions and
messages), and in owner cleanup: deleting all of a user's policy data
removes instructions, rules and handoffs (`policy_store::wipe_user_policy`),
and deleting a session cascades its handoffs. There is no separate
wipe endpoint today; session deletion is the user-facing path. User
removal goes through the admin API (`DELETE /api/admin/users/{name}`,
#131), which calls `App::wipe_user_data` (browser profiles/processes
first, then the sandbox base tree) and the generic owner wipe
(`user_wipe::wipe_store`), which removes these three tables as well;
`wipe_user_policy` remains for narrower callers.

## Residual risk

Owner-written rules and instructions are **policy instructions to the
agent gate, not a sandbox**. An `auto` rule only skips the *prompt*;
the call still runs inside the same Landlock/seccomp/per-user-UID
sandbox, under the same agent allowlist, and `sandbox.allowNetwork`
remains the network trust decision. A broad `auto` rule (e.g.
`{"tool": "shell"}`) effectively disables asking for that tool — the
gate cannot judge intent. Instructions are untrusted-direction text:
they are appended as owner preferences below the built-in prompt and
can be contradicted by safety/tool policy, but a malicious or careless
instruction can still bias the model within its allowed tools.
