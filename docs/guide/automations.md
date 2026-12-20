# Automations

You'll use this page when you want work to happen on a schedule — once,
every N seconds, or on a cron expression — instead of waiting for your
next chat message. Automations run in the background **without a hidden
model loop**: a `code` run creates no session and makes no model call.
Hans automations mirror the OpenCode v2.5.1 automation code-action
contract (`{state, now, runs, args}` in, `{state?, done?, send?}` out).

## Enable them (fail-closed)

Automations are off until an operator enables them. With
`automations.enabled` absent or `false`, the API answers `403`,
`/automation` is inactive and no scheduler thread starts.

```json
"automations": {
  "enabled": true,
  "maxPerUser": 20,
  "minIntervalSecs": 60,
  "codeMinIntervalSecs": 15,
  "tickSecs": 5,
  "codeTimeoutMs": 30000
}
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | master switch; absent means off |
| `maxPerUser` | `20` (1–200) | automations one user may own |
| `minIntervalSecs` | `60` | minimum `every` interval for `prompt`/`shell` actions |
| `codeMinIntervalSecs` | `15` | minimum `every` interval for `code` actions (must be ≤ `minIntervalSecs`) |
| `tickSecs` | `5` | scheduler wake interval (1–30 s) |
| `codeTimeoutMs` | `30000` | Code Mode budget per `code` run (also capped by `sandbox.codeTimeoutMs`) |

Restart the server after changing them. Every automation belongs to one
session (its *producing session*): creation is authorized once against
that session's agent, and re-checked on every run.

Structured observability (#120) has its own caps under the same block:
`observabilityEnabled` (default `true`), `eventMaxPerAutomation` (1000),
`eventRetentionDays` (30), `counterMaxNamesPerAutomation` (200) and
`counterRetentionDays` (365) - see
[Automation observability](../automation-observability.md).

## Triggers

| Trigger | Shape | Notes |
|---|---|---|
| once | `{"type": "at", "at": "2026-12-08T09:00:00Z"}` | RFC3339 timestamp (or epoch ms); must be in the future |
| interval | `{"type": "every", "seconds": 60}` | minimums above: 60 s, or 15 s for `code` |
| cron | `{"type": "cron", "expr": "30 7 * * 1-5"}` | five fields `minute hour day month weekday`; `*`, lists, ranges, steps; Sunday = 0 or 7 |

- `event` is **rejected**: Hans' MCP layer has no push subscriptions.
- `tz` (optional, create-level) is `UTC` (default), a fixed offset such as
  `+02:00` / `-05:30`, or an IANA timezone name such as `Europe/Berlin`.
  Cron slots are evaluated in local wall-clock time and converted to UTC on
  every run, so schedules stay at the same local time across DST transitions.
  Nonexistent local times (spring-forward gaps) are skipped to the next valid
  matching slot; ambiguous fall-back times resolve deterministically to the
  earliest matching UTC instant after the current time and are not replayed in
  a burst.
- `expires` (optional RFC3339) must be in the future and after the first
  due time; after expiry the automation ends instead of running.
- `runNow: true` runs the action once immediately at creation without
  changing the schedule.

## Actions

| Action | Shape | What happens |
|---|---|---|
| `prompt` | `{"type": "prompt", "prompt": "…", "notify"?: {"on": "finished"\|"failed"\|"always", "destination": "same"\|"new-thread"}}` | queues text for a session (same owner only; defaults to the producing session, or `sessionId` in the create body). Pure delivery — no model call at run time. `new-thread` delivers the result into a fresh owner session per run; matching runs publish a metadata-only `automation.notify` event. |
| `code` | `{"type": "code", "source": "…", "notify"?: {…}}` | runs a confined psychoscript program (see contract below). Creates **no session and no model call**; it only escalates when its `send` says so. |
| `shell` | `{"type": "shell", "command": "…", "notify"?: {…}}` | runs one operator-authorized fixed command in the sandbox; truncated combined output is stored as the run output. Single line, ≤ 8 KiB, no `sudo`/`chown`/`mount`/`setuid`. |

For a `decide` action, a branch's own `notify` rule takes precedence for that
run; otherwise the decide action's rule applies. `notify` never changes what
is delivered, only where a prompt result goes (`new-thread`) and which
metadata event is published.

### Run options: `mcpServers` and `systemPrompt` (#106)

Any top-level action may carry two optional run options:

| Field | Values | Default |
|---|---|---|
| `mcpServers` | array of server names the automation owner may use (an operator server with the role permission, or one of the owner's own user servers), de-duplicated, max 64 | `[]` — no MCP servers |
| `systemPrompt` | `"default"` (the standard Hans prompt) or `"agent"` (plus the target agent's prompt); anything else is a `400` | `"default"` |

A `decide` action's chosen branch **inherits** these top-level options. A
branch carrying its own `mcpServers` or `systemPrompt` is rejected with a
fixed `400` instead of being silently ignored.

They are validated at create/update time, persisted on the action, and
resolved **once** at the start of each run against the live MCP registry:
revoked or deleted servers drop out (never widen). The resolved subset and
prompt choice are pinned on the delivered prompt in the inbox message's
`metadata.runPins` (`{mcpServers, systemPrompt}`); only the session owner
sees that metadata, share grantees and public viewers do not. The consuming
turn keeps them: its MCP tool definitions are captured on the first
successful pinned step (a failed session read defers the capture; a vanished
row never captures), so a config reload cannot swap them. The pin is
intersected with the session's own stored subset (the pin narrows the session
subset and the session subset narrows the pin - neither widens the other); a
pin delivered mid-run applies from the next step
and later pins never replace it. The frozen offer is not a per-server
availability pin: dispatch still re-resolves the live registry, so only the
effective subset (session ∩ pin) is a hard cap. The pin's scope ends at the
delivered turn: a child or subagent started by the run inherits the MCP subset
(never widened) but not the prompt mode - it always keeps its own agent's
prompt, so `systemPrompt: "default"` cannot strip it. A `decide` action's
provider call still has no tools and no Hans system prompt; the options apply
to the prompts and branches it delivers. `plan` still sees no MCP tool.

Automations created before #106 have no stored options: their next run uses
the defaults above (no MCP tools, standard prompt). An inbox message already
queued before the upgrade carries no pin and keeps the old behaviour.

Authorization notes: `code` and `shell` actions require the producing
session's agent to have the `shell` tool — a `plan` session cannot create
them. Automation code also has no `code`, `ui`, `task` or other session
hooks: source that references automation/session words is rejected at
creation, and the VM withholds those globals at runtime anyway.

### The `code` contract

The program sees globals `state`, `now`, `runs` and `args`, plus the
seven sandbox host functions (`shell`, `read_file`, `write_file`,
`edit_file`, `list_files`, `glob`, `grep` — see
[Code Mode](code-mode.md)), the storage globals when enabled, and
`invoke_function` when persisted functions are enabled. It returns one JSON
object:

```js
// inputs: state (previous return state, initially null), now (epoch ms),
// runs (run count), args (create-time object, ≤ 16 KiB)
const out = shell({ command: "test -f ready.flag && printf yes || printf no" });
if (out.stdout === "yes") {
  return { state: { sent: true }, done: true,
           send: { prompt: "ready.flag appeared; continue the task" } };
}
return { state: { sent: false } };
```

| Return field | Meaning |
|---|---|
| `state` | any JSON value stored (encrypted) and handed back next run |
| `done: true` | ends the automation after this run |
| `send.prompt` | queues a prompt into the producing session's inbox |
| `send.to.subagent` | `{prompt, to: {subagent: "build"}}` starts exactly one silent child session with that agent instead of steering the parent |

A subagent `send` is authorized at creation time (the source must
reference `subagent`, and both the producing session's agent and the
target agent must be allowed to spawn, with `agent.maxSubagentDepth >= 1`
— so `plan` can never be the target). Without `done`/`send`, the return
value itself is stored (truncated) as the run output.

### Observability: logs, events and counters (#120)

A `code` action can also record structured observability data:

```js
counter("mail.decision");                       // delta defaults to 1
counter("mail.decision", 2);                     // aggregates, not rows
event("mail.classified", { decision: "spam" });  // flat fields object
log("info", "classified mail", { decision: "spam" });
```

`log(level, message, fields?)` (`debug`/`info`/`warn`/`error`), `event(name,
fields?)` and `counter(name, delta = 1)` all return `true` when recorded and
`false` when dropped (rate limit or storage error) — a dropped emission never
breaks the run. Invalid arguments throw a `TypeError`; when
`automations.observabilityEnabled` is `false` they throw
`observability is disabled`. Names are free per automation and counted per
automation, even with identical names elsewhere; `fields` is a flat object of
string/number/bool values, size-capped. Log messages and field values are
encrypted at rest, counters are stored as aggregates.

`event` and `counter` also publish `automation.event` / `automation.counter`
on the owner's global event stream (`GET /api/events`) for live UIs; the
payload carries ids, names and the aggregated counter value, never free text.
A `decide` action does not emit automatically: its branches call `event()`
explicitly. The complete, stable JSON contract (stats, events, pagination,
day buckets, retention) is in
[Automation observability](../automation-observability.md).

## Create and manage one

Via the REST API (owner-scoped; foreign ids answer `404`):

```
POST   /api/automations                       {name, trigger, action, sessionId, tz?, expires?, runNow?, args?} -> 201
GET    /api/automations                       list (own automations)
GET    /api/automations/:id                   one automation
PATCH  /api/automations/:id                   partial update (name, trigger, action, tz, expires, args)
POST   /api/automations/:id/pause             pause
POST   /api/automations/:id/resume            resume
POST   /api/automations/:id/run               run once now; never changes next_due_at
GET    /api/automations/:id/runs              run history (newest first, ?limit=)
GET    /api/automations/:id/stats             counter totals + event summary (?bucket=day)
GET    /api/automations/:id/events            structured events/logs (?limit=&before=&kind=&name=)
DELETE /api/automations/:id                   delete
```

Via chat, with the slash command — `create` takes the same JSON object
as the API body (the current session is the producing session):

```
/automation list
/automation create {"name":"standup","trigger":{"type":"every","seconds":300},"action":{"type":"prompt","prompt":"Summarize open items"}}
/automation status <id>
/automation stats <id> | events <id>
/automation pause <id> | resume <id> | run <id> | delete <id>
```

No client changes are needed: clients already route a leading `/` to the
command endpoint (see [Chat, agents and commands](chat-agents-commands.md#slash-commands)).

## Delivery, missed slots and retries

- Queued prompts join an agent turn as `role: "user"` messages with
  `metadata.automation` and are mirrored into the active SSE stream.
  Sleeping sessions receive the message on their next turn — there is no
  always-open SSE connection in v1. `GET /api/sessions/:id` reports
  `pendingAutomations` for the owner.
- The deterministic message id `msg_aut_<id>_<run>` makes retries
  idempotent: a repeated delivery cannot duplicate the message.
- Missed `every`/`cron` slots are **skipped, not replayed** — after
  downtime the job resumes at its next future slot.
- A failed run retries after **5 minutes**. If the user or the producing
  session has disappeared, the job is paused and retried after 1 hour.
- A manual `run` or `runNow` never changes `next_due_at`.

## Encryption

Names, actions, arguments, state, outputs and inbox text are encrypted
with the owner's key and AEAD-bound to the username, exactly like
messages — a row copied to another user fails to decrypt. See
[Access and security](access-security.md#encryption-at-rest) and
[docs/architecture.md](../architecture.md).
