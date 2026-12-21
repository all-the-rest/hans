# Global events (`GET /api/events`)

`GET /api/events` is an authenticated, owner-scoped Server-Sent Events
stream over the in-memory event bus (`src/events.rs`, `src/events_http.rs`).
It complements the per-turn SSE stream of `POST /api/sessions/:id/messages`:
a second client, an automation delivery, or a subagent finishing in another
session produces events here even when no turn stream is attached.

## Delivery model

Hans keeps **one owner-scoped event bus** (`src/events.rs`): a bounded
in-memory ring per owner, fanned out to every open connection of that owner.
A client may hold several concurrent SSE connections (up to 8 per owner) - for
example one per device or browser tab - each authenticated on its own request
and with an independent lifecycle: closing one connection never affects
another.

Every connection is routed strictly by owner: it only ever sees events of its
own user's sessions. Shared or public readers receive nothing about sessions
shared with them on this bus (their turn SSE stream remains their channel),
foreign session ids never appear, and public sharing does not widen the stream.
Filtering events down to one browser session stays an OpenChat client concern.

The ring keeps the last 2048 envelopes per owner in memory. Reconnect with
`?since=<seq>` or a `Last-Event-ID: <seq>` header to replay every retained
event after `seq`, then continue live. Delivery within the ring is
at-least-once: a reconnect may re-deliver the last frames, so clients must
deduplicate by envelope `id`/`seq` - and reset that dedupe state per
connection generation, because `evt_<seq>` ids repeat after a restart. If the
ring has a gap (`since+1` is below the oldest retained seq), or `since` is
larger than the last sequence this bus issued (a restarted server resets the
per-owner sequence), the first frame is `resync_required`; afterwards a client
should refetch state (`GET /api/sessions`, then messages) instead of trusting
its cached cursor. Restart detection is deliberately partial: a stale `since`
at or below the new generation's next sequence - and still inside the retained
ring - looks exactly like a valid cursor, so replay silently continues into
the new epoch. Apart from the `resync_required` frame (which can carry a seq
at or below `since` after a restart), every frame on this stream is above
`since` (replay only sends `seq > since`), so a defensive "any received `seq`
below `since` means restart" check fires on resync at best, never on the
silent splice: a client that needs a hard restart boundary should treat every
new connection as a new generation, never rely on seq monotonicity across
reconnects. Each connection has its own bounded channel
(`CHANNEL_CAP` = 256, or the number of pending replayed frames if larger); a
slow or full subscriber is dropped rather than blocking the server, and the
client reconnects with `since`.

## Envelope

Every frame is one JSON envelope (also the SSE `id:` value is its `seq`):

```json
{"id": "evt_42", "seq": 42, "created": 1765000000000, "type": "session.created", "data": {"sessionId": "ses_1", "agent": "general"}}
```

- `id` is `evt_<seq>`; `seq` is a **per-owner** monotonic counter starting at 1 for each owner (one user's seq reveals no other user's volume). It is monotonic per process generation only: after a restart it starts over, so `evt_<seq>` ids repeat and dedupe state must reset per connection generation.
- `created` is milliseconds since the Unix epoch.
- Frames may be preceded/followed by `: ping` heartbeat comments (about
  every 15 s); ignore comment lines.

## Event types and payloads

Payloads carry ids, roles, field names and sanitized categories only —
never message content, session titles, MCP server configuration, provider
error bodies, automation payloads or keys.

| type | data | emitted when |
| --- | --- | --- |
| `config.reloaded` | `{"generation", "changedKeys": ["mcp"], "outcome": "applied"\|"restart-required"\|"invalid"}` | `POST /api/admin/config/reload` completed (owner = triggering admin); only generation, top-level key names and a fixed outcome — never config values, paths or secrets (#97 Phase 1) |
| `session.created` | `{"sessionId", "agent"}` | `POST /api/sessions` succeeds (user HTTP create only) |
| `session.updated` | `{"sessionId", "fields": ["title"]}` | `PATCH /api/sessions/:id` succeeds; changed field names (deterministic order `title`, `model`, `pinned`, `archived`, `mcpServers`, `systemPrompt`) plus the new values of the changed fields (`title` string capped at 1024 chars, `model` string, `pinned`/`archived` bools, `mcpServers` array of server names; #73/#106; `systemPrompt` is named only, its content is never included, #108; owner-only bus; repeating an unchanged `mcpServers`/`systemPrompt` value publishes nothing). Pause/resume (`POST .../pause|resume`, #65) publish the same type with `fields: ["paused"]` and `paused` bool — only on an actual state change (idempotent repeats publish nothing) |
| `session.compacted` | `{"sessionId", "compactionId"}` | a new compaction summary was stored (`POST /api/sessions/:id/compact`); idempotent replays publish nothing |
| `queue.enqueued` | `{"sessionId", "entryId"}` | a prompt was queued for a busy session; never the text |
| `queue.delivered` | `{"sessionId", "entryId", "messageId"}` | a queued prompt was delivered as a user message (also publishes `message.added`) |
| `queue.cancelled` | `{"sessionId", "entryId"}` | a pending queued prompt was cancelled |
| `session.deleted` | `{"sessionId"}` | `DELETE /api/sessions/:id` succeeds |
| `message.added` | `{"sessionId", "messageId", "role"}` | a durable `user`, `assistant` or `tool` message is persisted (including automation inbox deliveries drained into a transcript) |
| `run.started` | `{"sessionId"}` | a turn actually starts (session lock acquired); subagent child sessions publish for their own session id under the same owner |
| `run.finished` | `{"sessionId", "messageId"}` | the turn completed; `messageId` is the final assistant message |
| `run.failed` | `{"sessionId", "category"}` | the turn failed for another reason; `category` is exactly one of `provider`, `internal` (never error text) |
| `run.interrupted` | `{"sessionId"}` | the turn was cancelled, aborted or its client disconnected — emitted instead of `run.failed` |
| `job.started` | `{"jobId", "kind", "sessionId", "label", "status", "startedAt", "endedAt", "error", "resultFiles", "timeline"}` | an in-memory background job started; `kind` is `turn`, `subagent`, `automation` or `shell` (shell-action automations), `jobId` matches the `id` of the corresponding `GET /api/jobs` row; `sessionId` is the job's session (for subagents the child session id), `label` is the agent id/automation name only — never prompt/message/output text; `status` is `running` and `endedAt` is `null`; `error` is `null` on the bus and events carry `{code}` only (the bounded `{code,message}` exists only on `GET /api/jobs` rows) |
| `job.updated` | `{"jobId", "kind", "sessionId", "label", "status", "startedAt", "endedAt", "error", "resultFiles", "timeline"}` | a job's state changed (metadata fields are filled in as they arrive, e.g. `resultFiles`); `job.finished` follows immediately on settlement |
| `job.finished` | `{"jobId", "kind", "sessionId", "label", "status", "startedAt", "endedAt", "error", "resultFiles", "timeline"}` | a job settled (`status` = `finished` or `failed`, `endedAt` set); correlates with the matching `GET /api/jobs` row; `error` is `null` or `{code}` on the bus (never a message), `resultFiles` are base names only and `timeline` is a bounded list of `{at,state}` entries (#101); `resultFiles` currently records successful direct `write_file`/`edit_file` tool calls (not Code Mode host calls) |
| `automation.delivered` | `{"sessionId", "automationId"}` | an automation prompt (including a `decide` prompt branch and code `send.prompt`) was enqueued into a session inbox |
| `automation.run.finished` | `{"automationId", "run", "outcome", "trigger", "action", "durationMs"}` | a claimed automation run settled (#61), including lease-expiry `failed` settlements; ids/metadata only — never output/error/preview text (clients fetch `GET /api/automations/:id/runs` for detail) |
| `automation.notify` | `{"notificationId", "automationId", "run", "on", "destination", "sessionId", "outcome"}` | a settled run matched the action's `notify` rule (#100); `notificationId` is `ntf_<automation>_<run>`, `sessionId` is the delivery target of a prompt-action result (the fresh thread for `new-thread`), `null` for code/shell actions (even when code `send.prompt` delivers) or a failed thread creation, `outcome` is `finished`/`failed`/`skipped`; ids/status only, never prompt or output text |
| `automation.event` | `{"automationId", "name", "run"}` | a Code Mode automation run called `event()` (#120); the event name only - never the field values (clients read `GET /api/automations/:id/events`) |
| `automation.counter` | `{"automationId", "name", "delta", "total", "run"}` | a Code Mode automation run called `counter()` (#120); `total` is the name's aggregated value after the increment - never free text |
| `notification.read` | `{"notificationIds"}` | the owner acknowledged delivered notifications via `POST /api/notifications/read` (#100); keeps every client of that user in sync, no content |
| `mcp.user_server` | `{"action", "name", "status"}` | an owner-scoped user MCP server (#103, or an approved #93 config proposal) was created/updated/deleted, had its credential set/cleared, or ran test/reconnect/stop; `action` is a fixed verb and `status` a fixed class — never a URL, credential, header name or config content |
| `mcp.config_proposal` | `{"action", "id", "target", "status"}` | an agent-proposed MCP configuration change (#93) was created (`proposed`/`pending`), confirmed (`approved`/`applied`) or declined (`denied`/`denied`); `id` is the proposal id, `target` is `operator`/`user` and every other value is a fixed class — never a server URL, description, credential or config value; applying a user-target proposal also publishes the #103 `mcp.user_server` event |
| `permission.asked` | `{"sessionId", "requestId", "tool"}` | the gate opened a permission request (#56) |
| `permission.replied` | `{"sessionId", "requestId", "decision"}` | a permission request was allowed/denied/expired/cancelled (decision only) |
| `permission.rule_allowed` | `{"sessionId", "tool", "ruleId", "server"?}` | a standing rule (#64) allowed a tool without a prompt; ids only, never arguments or output (the audit row `rule.outcome` carries the same rule id) |
| `form.asked` | `{"sessionId", "formId"}` | the question tool opened a form (#56); never the question body |
| `form.replied` | `{"sessionId", "formId", "decision"}` | a question form was answered/expired/cancelled; never the answer text |
| `handoff.requested` | `{"sessionId", "handoffId", "ruleId"}` | a custom `handoff` rule (#64) stopped a tool call and persisted a handoff item for the owner; ids only, never tool arguments |
| `attachment.attached` | `{"sessionId", "attachmentId", "surface", "role", "seq"}` | an owner attached a client surface (`role`: `controller`/`viewer`) on a session (#89/#150); no capabilities/URLs/credentials |
| `attachment.replaced` | `{"sessionId", "attachmentId", "replacedAttachmentId", "surface", "role"}` | a new controller attach replaced the active controller token for the same `(owner, session, surface)`; the old token cannot return |
| `attachment.detached` | `{"sessionId", "attachmentId", "surface", "reason"}` | explicit detach, idle TTL expiry or disconnect grace expired (`reason`: `requested`/`idle`/`disconnected`) |
| `attachment.control` | `{"sessionId", "attachmentId", "requestId", "status"}` | a server-side command was queued for an active attachment; announces the request id only, **never** tool arguments, tool names, results, URLs or credentials |
| `resync_required` | `{}` | replay was requested across a ring gap (`since+1` below the oldest retained seq), or from a `since` beyond the last issued seq (a restarted server reset it); refetch state afterwards |

Forks publish the existing `session.created` for the new session; pin/archive publish `session.updated` with `pinned`/`archived` field names and bool values; pause/resume publish it with `paused` name and value (see `docs/session-pause.md`). A session MCP subset change publishes `session.updated` with `fields: ["mcpServers"]` and the server-name array only (no URL, credential or config content); the change takes effect at the session's next step (#106). A session system-prompt change (#108) publishes `session.updated` with `fields: ["systemPrompt"]` and **no** value (the prompt text never reaches the bus); it also takes effect at the next step. Permission requests and question forms publish `permission.asked|replied` and `form.asked|replied` (ids/decisions only; see `docs/tool-gates.md`). A custom `handoff` rule publishes `handoff.requested` (ids only; see `docs/policy.md`). Client attachment control-plane events (#89) are ids/status only; command arguments and result payloads never appear on the bus, and the existing 8 KiB payload cap still applies (oversized data is replaced by a truncated placeholder).

## Out of scope: todo/plan checklists and one-shot timers

Hans has no transcript todo/plan checklist state (the `plan` agent is a
read-only mode, not a persisted todo API) and no per-run one-shot timer with a
message condition or cancel-on-read semantics (automations are recurring or
scheduled runs). There are deliberately **no** `todo.*` or `timer.*` events or
scoped read endpoints; clients should treat those transcript patterns as
unavailable in Hans instead of inventing events. Job lifecycle events above are
the supported surface for settling running turn/subagent rows.

## Limits and auth

Same authentication and secure-cookie handling as the session routes.
`GET /api/events` is rate-limited to 30 connections per user per minute - a
refilling token bucket (one token every 2 s), checked before the subscription
cap - so beyond that it answers `429` with a `Retry-After` hint; a user may
hold 8 concurrent subscriptions per owner, and a 9th concurrent connection is
answered with `429` and `Retry-After: 60`. A disconnect/reconnect within the
ring does not lose the terminal event of a run: `run.finished`, `run.failed`
and `run.interrupted` are ordinary ring events and replay like any other;
past the ring, `resync_required` is the recovery path.

## Decision automations (`decide`)

The `decide` automation action (`src/decide.rs`) makes exactly one provider
call per run with only the automation's `decisionPrompt` as system prompt —
no Hans agent system prompt, no tools and no session history — then
deterministically runs the branch action named by a strictly validated
label (or the configured fallback). A `prompt` branch only enqueues into
the session inbox (publishing `automation.delivered` like any prompt
action); it never starts a turn by itself. This differs from generator
automations (`prompt` actions read by the next real turn are similar in
delivery, but `code` actions run no model at all): `decide` costs one
small classification call per run, is probabilistic (only its label is
trusted), and can never invent free-text actions beyond the configured
branches. Fail-closed: without a configured decision provider or a
catalogue `model` on the action, `decide` cannot be created or run.
