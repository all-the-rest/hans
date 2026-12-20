# Chat, agents and commands

You'll use this page when you send your first message and want to know
which agent should run it, what its tools may do, how subagents show up,
and how slash commands differ from ordinary chat text.

## Sessions

A session is one conversation owned by exactly one user, stored with an
agent id, a title and a transcript. Other users' session ids answer `404`
(never `403`), so their existence does not leak.

- Create: `POST /api/sessions` with `{"title": "optional", "agent": "general"}`
  (agent defaults to `general`); an optional `systemPrompt` is described
  below.
- Read: `GET /api/sessions/:id` returns the session, its messages, its
  `goal` (`null` when none) and — for the owner only — `pendingAutomations`.
- Rename: `PATCH /api/sessions/:id` with `{"title": "..."}`. PATCH is
  limited to 30 requests per minute and user (`429` with `Retry-After`).
- Delete: `DELETE /api/sessions/:id` also deletes all descendant subagent
  sessions.
- Send a message: `POST /api/sessions/:id/messages` with
  `{"content": "..."}` returns an SSE stream (`user`, `step`, `assistant`,
  `tool_call`, `tool_result`, `subagent`, `ui`, `done`, `error`).

### Session system prompt

One session can carry an optional owner-provided instruction text, for
example a Companion persona:

- Set it at create (`{"systemPrompt": "..."}`) or later
  (`PATCH /api/sessions/:id {"systemPrompt": "..."}`). It is capped at
  16 KiB, stored encrypted, and only the owner may write it (foreign ids
  `404`, readable grantees `403`). Readable grantees and public viewers see
  it in the session payload, like agent, model and goal.
- It is injected on every step after your custom instructions and before
  the goal, labelled as owner-provided session instructions. It never
  overrides the sandbox rules, tool policy or base prompt and never grants
  tools: a `plan` session stays read-only.
- It applies to every agent mode, including automations with
  `systemPrompt: "default"`. Subagent sessions do not inherit it.
- On create, absent, `null` or `""` means no prompt. On PATCH, absent
  means unchanged, `null` answers `400`, and `""` clears it. NUL and other
  control characters (except newline, CR and tab) answer `400`.
- A fork keeps the source session prompt, re-sealed for the same owner
  (never a byte copy of the ciphertext).
- This session field is free text; the automation action `systemPrompt`
  is a different thing: an enum `"default"`/`"agent"` selecting prompt text.

## Pick an agent

The agent id is fixed in the session row; the prompt and tool allowlist
live in the server (`src/agents.rs`), so a database row can never grant
itself more rights. `GET /api/agents` lists the registry and the default.

| Agent | Tools | Spawn (`task`) | Use for |
|---|---|---|---|
| `general` (default) | shell, read_file, write_file, edit_file, list_files, glob, grep, code, rename_session, ui, mcp_config_propose (+ app_bundle, document) | yes | general work |
| `build` | same full set as `general` | yes | implementation: edit, run, verify |
| `plan` | read_file, list_files, glob, grep only | **no** | inspect and propose, never modify |

`plan` is read-only by construction: no `shell`, `write_file`,
`edit_file` or `code`, and no `task` tool, so it cannot delegate write
work to a more privileged agent either. A hallucinated `task` call from
`plan` is rejected by the server.

## Subagents (`task`)

`general` and `build` can delegate a self-contained subtask with the
`task` tool (`description`, `prompt`, optional `agent`, default
`general`). The subagent:

- gets its **own session** with its own history and agent policy — it
  cannot see your conversation, so every needed detail goes in `prompt`;
- appears in the normal session list (indented under its parent in the
  clients) and can be opened and messaged directly;
- is listed by `GET /api/sessions/:id/children`;
- returns its final answer to the parent as the `task` tool result.

Depth is capped by `agent.maxSubagentDepth` (default `2`; `0` disables
subagents entirely; allowed range 0–8). The cap is enforced both by not
offering the tool at the limit and by rejecting a hallucinated call.
Deleting a parent deletes its descendants.

## Slash commands

Clients detect a message whose first non-space character is `/` and send
it to the command endpoint instead of the message endpoint — the same
split OpenCode uses:

- `POST /api/sessions/:id/command` with `{"command": "goal", "arguments": "…"}`
  (owner-only; a shared reader gets `403`). The response is the same SSE
  stream as a message turn and ends with `done`. Unknown commands answer
  `400` with the known list.
- `POST /api/sessions/:id/messages` is unchanged: a `/goal …` sent there
  is ordinary text and never changes state.
- `//text` is the client escape: one leading slash is removed and the
  rest is sent as a literal message. Use it to discuss a command without
  running it.

| Command | Effect |
|---|---|
| `/help` | list the available commands |
| `/goal …` | set, show, pause, resume, verify or clear the session goal (below) |
| `/automation …` | manage background automations, when enabled — [Automations](automations.md) |
| `/function …` | manage persisted functions, when enabled — [Code Mode](code-mode.md#persisted-functions-issue-44) |

Commands never reach the model: they write a note row into the transcript
and stream it back. Native commands live in `src/commands.rs`; `/goal` is
the shipped `goal` plugin (`plugins/goal.ps`, enabled by default), so it
goes through the same plugin command path as operator plugins. Disabling it
with `plugins.goal.enabled=false` removes `/goal`, the goal prompt section
and the after-turn verification; the `goal` field stays `null`. Leftover goal
state is not deleted and, while the plugin is disabled, still pins the
session against retention.

## Session goals (`/goal`)

`/goal` stores one objective per session as plugin state
(`session_plugin_state`). It is encrypted at rest, bound to the owner,
shown in clients as a bar with status and Pause/Resume/Verify/Clear
controls, and injected into the system prompt **only while active** (text
and verification command are capped at 8 KiB). An active or paused goal
pins the session against retention.

| Input | Effect |
|---|---|
| `/goal <text>` | set or replace the objective: status `active`, keeps any existing verify command, clears the last check |
| `/goal`, `/goal status` | show text, status, verify command and last check |
| `/goal pause` / `/goal resume` | pause or resume the goal |
| `/goal clear` | delete the goal |
| `/goal verify <command>` | store the verification command; sets status `active` and invalidates a previous `verified` |
| `/goal verify none` | remove the verification command |
| `/goal verify` | run the verification command now (see below) |
| `/goal continue` | enqueue one more round, bounded by `maxRounds` |

Rounds: `rounds` counts synthetic continuation requests (`/goal continue`).
At `maxRounds` (default 50) continuation pauses; `/goal resume` starts a
fresh budget. Automatic verification is **not** capped: a successful turn
always checks an active goal with a verification command. A goal without a
verification command never continues itself: a queued round is delivered by
the next run that drains the queue, so send a message (or let an active run
finish) to start it.

Verification semantics:

1. The command runs as the session owner in the normal sandbox (same UID
   and timeout; combined output capped at 4 KiB).
2. Exit `0` → status `verified`; any other exit → status `paused`.
3. After **every** successfully completed turn, an active goal with a
   verification command is checked automatically — so a goal is either
   verified green or paused, never silently stale.
4. `verified` is written **only** by the server after exit 0. The model's
   words never change the status: the working agent has no goal tool and
   no API credentials, and sandbox network access is off by default. State
   changes are audited as `plugin.goal.*`.
5. If you pause or clear the goal while a check is running, the stale
   result is discarded instead of resurrecting the old state.
6. `plugins.goal.enabled: false` disables the mechanism; the `goal` session
   field then stays `null`.

Typical loop: `/goal ship the fix`, `/goal verify cargo test`, then chat
normally — each finished turn re-runs the test suite for you.

Next: schedule work in the background with [Automations](automations.md),
or batch tool calls with [Code Mode](code-mode.md).
