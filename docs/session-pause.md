# Session pause/resume (#65)

A session can be **paused** by its owner. Pausing stops the session's
current main turn, blocks new turns, and **holds** (does not skip)
automation deliveries and queued prompts until the session is resumed.
The state is stored as a nullable `sessions.paused_at` timestamp
(millisecond epoch; `NULL` = active), migrated idempotently like
`pinned`/`archived`, exposed in every session payload as
`paused` (bool) and `pausedAt` (number or `null`, always present), and
survives a restart. It is a plain timestamp, not secret text, so key
rotation (`rekey`) does not touch it.

## Routes

| Route | Who | Behavior |
| --- | --- | --- |
| `POST /api/sessions/:id/pause` | owner only | Pauses; `200` with the session JSON |
| `POST /api/sessions/:id/resume` | owner only | Resumes; `200` with the session JSON |

- Auth is required (same as every session route). An invisible id
  (foreign or unknown) answers `404` — existence never leaks. A
  readable non-owner (shared/public) answers `403`, like `PATCH` and
  `interrupt`.
- Bodies take no arguments: an empty body or `{}` is accepted; any
  field answers `400 unknown field: <name>`; a non-object body `400`.
- Both routes are **idempotent**: pausing an already-paused session or
  resuming an active one answers `200` with the unchanged session and
  publishes **no** new audit row or bus event (`pausedAt` is unchanged).
- On an actual change only: audit `session.pause` / `session.resume`
  with the session id as the detail (never content), and the global
  bus emits `session.updated` with `{"sessionId", "fields": ["paused"]}`
  (owner-routed, ids/field names only — see `docs/events.md`).

## Ordering: persist-then-cancel

`pause` first persists the paused state, then signals the active main
turn through the existing cancel flag (`Agent::interrupt`, the same
flag a client disconnect and `POST .../interrupt` use). Persisting
first means no inbox/queue drain can run after the pause lands. The
pause response is sent after signalling cancellation; it does **not**
wait for the running turn's stream termination. The running turn
unwinds asynchronously afterward with the existing **interrupted**
outcome (per-turn `run.interrupted`, never `run.failed`/provider),
but it is already doomed by the cancel signal. `resume` only clears
the state; it never starts a turn by itself.

Only this session's own turn flag is signalled: the route never
interrupts other sessions, never writes a child session's paused
state, and never pauses or cancels an automation schedule. (A
subagent step already running *inside* the cancelled main turn shares
that turn's cancel flag, exactly as for `/interrupt`; a child session
targeted directly — by id or by an automation `send.to.subagent` —
has its own unpaused row and keeps running.)

## While paused

After auth/scope checks and **before** body validation, queueing,
auditing a message, or starting a turn:

- `POST /api/sessions/:id/messages` → `409`
  `{"_tag":"Conflict","message":"session is paused"}` — including
  `queue:true` / `delivery:"queue"` requests, which are refused, not
  queued. No user message row is added.
- `POST /api/sessions/:id/command` → the same `409` body. No command
  row is added.

The gate is enforced in the HTTP route (checked on the fetched session
and re-checked fresh just before enqueue/reserve) and again at agent
run entry (`run_unlocked` re-reads the session's own row), so a direct
agent caller cannot start a turn on a paused session either — and a
parent's pause never blocks a child, whose row is separate.

Unchanged while paused: `POST .../interrupt` still answers, and
`GET` reads, `PATCH` (title/model/pinned/archived/mcpServers/systemPrompt), `fork` (the fork
starts **unpaused**), `compact`, shares, and `DELETE` all behave as
before. The busy error for an active, unpaused run is unchanged
(`409 SessionBusy` / `202` when queued).

## Held deliveries

Pause holds instead of skipping:

- **Automation deliveries** (`prompt`, a `decide` prompt branch, code
  `send.prompt`) keep enqueueing into `session_inbox` exactly as
  today, but the merged drain (`drain_automation_inbox`) re-reads the
  paused state and returns without claiming anything while paused.
  After `resume`, the next run drains them exactly once, with their
  metadata, as user messages.
- **Queued user prompts** (`session_queue`) enqueued before the pause
  likewise stay pending while paused (a pause interrupting their run
  retains them, like `/interrupt`) and drain on the next run after
  resume.
- Drain order is the existing #57 merged order: `created_at`
  ascending, automation before user queue on ties, then entry id —
  applied at the next run's start (after that run's own triggering
  user message), at step boundaries, and on the success path.
- Entries already drained into the transcript before the pause stay
  delivered (normal).

## Pause ≠ stop ≠ cancel-schedule

| Action | Stops the current main turn? | Blocks new messages/commands? | Holds automation deliveries? | Affects schedules / other sessions? |
| --- | --- | --- | --- | --- |
| **Session pause** (`POST .../pause`) | yes — interrupted outcome | **yes (`409`)** | **yes — held in inbox until resume** | no schedules touched; child sessions keep their own state |
| **Interrupt** (`POST .../interrupt`) | yes — this turn only | no | no (retained entries drain at the next run) | no |
| **Automation pause** | no | no | no (only that automation stops firing) | stops future runs of that one schedule |
| **Delete/cancel automation** | no | no | no | removes/stops that schedule entirely |
| **Session resume** (`POST .../resume`) | — | re-enables | releases held inbox/queue entries to the next run | — |

There is no separate server-side "stop agent" switch beyond these:
interrupt stops one turn; pause additionally gates the session until
an explicit resume. Timed auto-resume and cross-session rollups are
out of scope (clients aggregate per-session `paused`).
