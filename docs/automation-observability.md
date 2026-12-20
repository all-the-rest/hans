# Automation observability API (#120)

Code Mode automation runs can emit structured logs, events and counters.
This page is the **stable contract** for third-party UIs: the script
surface, the JSON shapes, auth, pagination, time buckets and retention.
Existing fields are never removed or renamed; clients must ignore unknown
fields.

## Script surface

Inside an automation `code` action (in addition to `state`, `now`, `runs`,
`args`, the sandbox functions, `invoke_function` and the storage globals):

| Global | Signature | Meaning |
|---|---|---|
| `log` | `log(level, message, fields?)` | one log line; `level` is `debug`, `info`, `warn` or `error` |
| `event` | `event(name, fields?)` | one domain event |
| `counter` | `counter(name, delta = 1)` | add to a named counter aggregate |

All three return `true` when the emission was recorded and `false` when it
was dropped (rate limit, storage error, or the owning automation was deleted
concurrently - the write re-checks the automation row inside its
transaction) - a dropped emission never throws, so observability can never
break a run. Invalid arguments throw a
`TypeError`; with `automations.observabilityEnabled: false` every call
throws `ToolError: observability is disabled`.

- Names (events, counters and field keys) match
  `^[A-Za-z0-9._:/-]{1,128}$` (field keys: at most 64 bytes). Names are
  free per automation: two automations may use `mail.decision` without
  sharing a counter.
- `fields` is a flat object of string/number/boolean values: at most 32
  keys, string values at most 1024 bytes, serialized at most 4 KiB.
- Log messages are 1..=4096 bytes: non-empty, at most 4 KiB.
- `counter` deltas are integers `1..=1000000`; the aggregate saturates at a
  large fixed maximum instead of overflowing.
- A `decide` action does not emit anything automatically; its script calls
  `event()` explicitly when it wants a decision on the record.
- Only automation code actions get these globals. Chat Code Mode runs have
  no automation id or run index to scope rows to, so `log`/`event`/`counter`
  are not defined there (decision: no chat-side observability globals).
- Emissions are rate limited in their own bucket, separate from the shared
  tool bucket: a chatty script can be dropped but never starves a later
  `shell`/`invoke_function` call in the same run. The bucket uses the same
  configured `limits.toolCallsPerMinute` value but is independent per
  owner; there is deliberately no separate observability limit knob. A
  write re-checks that the automation still exists inside its transaction,
  so deleting an automation is final for stored rows even for a run that
  was already claimed. The live bus event is published after the commit: a
  delete committing in that window can still deliver one non-secret,
  owner-scoped event for the deleted id (clients treat an event for an
  unknown id as stale).

Example:

```js
const decision = "customer inquiry";
counter("mail.decision");
counter(`mail.decision.${decision}`);
event("mail.classified", { decision });
log("info", "classified mail", { decision });
return { state: { last: decision } };
```

## Read API

Both routes are owner-scoped like every automation route: authentication
is the normal API auth (Basic, session cookie or SSO), and a foreign or
unknown automation id answers `404` - never `403`. `plan` sessions are
read-only and cannot create code automations at all. Reads are bounded by
the page size and summary caps; they are not rate limited (the same as the
other automation `GET` routes) - only emissions and writes are.

### `GET /api/automations/:id/stats`

Optional query: `bucket=day` (any other value is a `400`).

```json
{
  "automationId": "aut_0123",
  "generatedAt": 1766060000000,
  "counters": [
    {"name": "mail.decision", "total": 12, "updatedAt": 1766059000000}
  ],
  "counterDays": [
    {"name": "mail.decision", "dayStart": 1766016000000, "date": "2025-12-18", "total": 4}
  ],
  "events": {
    "total": 34,
    "byName": [
      {"kind": "event", "name": "mail.classified", "count": 20},
      {"kind": "log", "name": "info", "count": 14}
    ],
    "byDay": [
      {"dayStart": 1766016000000, "date": "2025-12-18", "count": 10}
    ]
  }
}
```

- `counters[].total` is the cumulative sum over all retained day rows; it
  is not derived from events, so event pruning never loses a counter.
- `counterDays` and `events.byDay` are present only with `bucket=day`.
  Buckets are whole **UTC** days: `dayStart` is the epoch-ms start,
  `date` the `YYYY-MM-DD` label.
- `events.byName` groups events by name and logs by level (`kind` tells
  them apart), busiest first.

### `GET /api/automations/:id/events`

Query parameters:

| Parameter | Default | Meaning |
|---|---|---|
| `limit` | `50` | page size, `1..=200` (larger values are clamped) |
| `before` | - | exclusive id cursor: only rows with `id < before` |
| `kind` | - | `event` or `log` |
| `name` | - | exact event name (or log level) |

A present-but-invalid value is a `400` with a fixed message. Rows are
newest first:

```json
{
  "automationId": "aut_0123",
  "data": [
    {
      "id": 42,
      "automationId": "aut_0123",
      "run": 7,
      "kind": "event",
      "name": "mail.classified",
      "level": null,
      "message": null,
      "fields": {"decision": "spam"},
      "createdAt": 1766060000000
    }
  ],
  "nextBefore": 42
}
```

- `run` is the automation run index (or `null` when unavailable).
- `kind` is `event` (then `name` is the event name, `level`/`message`
  are `null`) or `log` (then `name` and `level` are the level, and
  `message` is the log text).
- `fields` is the decrypted flat object (`{}` when none).
- `nextBefore` is the cursor for the next page, `null` when this page was
  the last one. Pass it as `before=`.

## Live updates

On top of the owner-scoped global event stream (`GET /api/events`, see
[events.md](events.md)), emissions publish:

| type | data |
|---|---|
| `automation.event` | `{"automationId", "name", "run"}` |
| `automation.counter` | `{"automationId", "name", "delta", "total", "run"}` |

Payloads carry ids, names and the aggregated counter value only - never
the log message or the field values; clients fetch `GET .../events` for
detail. Logs are not published on the bus.

## Retention

| Setting (`automations.*`) | Default | Effect |
|---|---|---|
| `observabilityEnabled` | `true` | master switch for the three globals |
| `eventMaxPerAutomation` | `1000` | hard cap of event/log rows per automation (newest kept) |
| `eventRetentionDays` | `30` | age bound for event/log rows; `0` = cap only |
| `counterMaxNamesPerAutomation` | `200` | distinct counter names per automation |
| `counterRetentionDays` | `365` | age bound for counter day rows; `0` = keep until deletion |

Pruning runs when a new emission is written, so a dormant automation keeps
what it had. Deleting an automation deletes its events and counters in the
same transaction. The `reset`/cleanup surfaces of the KV storage do not
touch observability rows; only the automation owner can read them.

## Storage and privacy

Log messages and the field JSON are sealed at rest with the owner key
(AEAD associated data = username), like every other automation text field.
Names, levels, run indices, timestamps and counter totals are metadata.
Counter aggregates are one row per name and UTC day - never one row per
increment - so a busy counter stays small.
