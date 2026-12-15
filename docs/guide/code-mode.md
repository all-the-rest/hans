# Code Mode and persisted functions

You'll use this page when a task needs several tool calls that should
happen in one step, or when you want a named program you can call again
later — from chat or from a scheduled automation.

## Code Mode (the `code` tool)

The `code` tool runs a confined JavaScript program in a psychoscript VM.
The VM itself has no direct filesystem, network, process, `require` or
timer access — there is no `fs`, `fetch`, `process` or timer API. The
only way out is the host functions below, and every host call runs in the
user's kernel sandbox exactly like a normal tool call (`shell` obeys the
sandbox network policy, which is off by default).

```js
const listing = list_files({ path: "." });
const result = shell({ command: "wc -l *.txt" });
return { listing: listing.split("\n").slice(0, 10), lines: result.stdout.trim() };
```

`console.log` output is captured and returned as `logs`. A thrown tool
error is catchable inside the program; an uncaught error fails the tool
call with its diagnostic and source location. Return a JSON-serializable
value.

### Host functions

Sandbox globals (available in every context):

| Function | Returns |
|---|---|
| `shell({ command, workdir?, timeout? })` | `{ stdout, stderr, code, truncated }` |
| `read_file({ path, offset?, limit? })` | file text (line window when `offset`/`limit` given) |
| `write_file({ path, content })` | `{ path, bytes }` |
| `edit_file({ path, old_text, new_text, replaceAll? })` | `{ path, bytes }` |
| `list_files({ path? })` | `ls -la` output for the directory |
| `glob({ pattern, path?, hidden?, limit? })` | `{ files, truncated }` |
| `grep({ pattern, path?, include?, literal?, caseSensitive?, limit? })` | `{ matches, truncated }` |

Session hooks (added only when a chat agent runs the `code` tool — they
inherit the agent's allowlist, the authenticated owner, the rate limiter
and the turn's cancellation flag):

| Hook | Notes |
|---|---|
| `rename_session({ title })` | renames the current session |
| `ui({ blocks })`, `app_bundle(…)`, `document(…)` | typed widgets / vetted apps / documents — see [Clients](clients.md#typed-ui-blocks) |
| `task({ description, prompt, agent? })` | delegates to a subagent, subject to the depth cap |
| `save_function({ name, project?, source })` | persists a function (below; fails when disabled) |
| `invoke_function({ name, project?, args? })` | calls a persisted function (below; fails when disabled) |

There is deliberately no `code` global inside Code Mode: programs cannot
recurse into the VM.

### Limits

| Limit | Default |
|---|---|
| Program size | 64 KiB |
| CPU budget (`sandbox.codeTimeoutMs`) | 30 s |
| Time between host handovers | 5 s slices |
| Heap (`sandbox.codeMaxHeapBytes`) | 128 MiB |
| Returned output (`sandbox.codeMaxOutputBytes`) | 256 KiB |

## Persisted functions (issue #44)

A persisted function is a named, per-user psychoscript program stored on
the server. It is **off by default** — fail-closed, like automations:

```json
"functions": { "enabled": true, "maxPerUser": 20 }
```

`maxPerUser` (default 20, range 1–200) caps how many functions one user
may store; updating an existing function does not count against the cap.
With the gate off, the API answers `403`; the `save_function`/
`invoke_function` globals are still installed, but calls to them fail
with a clear `functions are disabled` error (and store nothing), and
automation code calling `invoke_function` fails the same way.

### Save a function

Three ways, all owner-scoped and audited (`function.save`):

1. From a chat `code` program, via the `save_function` hook —
   `{name, project?, source}`. Only agents with the `code` tool
   (`general`/`build`, never `plan`) may save, and only when enabled.
2. Via the API: `POST /api/functions` with `{name, project?, source}`
   returns `201` and the stored record.
3. Via chat: `/function create {"name":"…","source":"…"}` — plus
   `/function list` and `/function delete <id>`.

Saving the same `(project, name)` again replaces the source and keeps the
id and call counters. `GET /api/functions` lists metadata only (no
sources); `GET /api/functions/:id` returns one record including its
source; `DELETE /api/functions/:id` deletes it. Foreign ids answer `404`.

### Call a function

From a chat `code` program or an automation `code` action:

```js
const summary = invoke_function({ name: "summarize", args: { path: "notes.md" } });
```

`invoke_function({name, project?, args?})` runs the stored program in a
fresh VM with an `args` global (default `{}`) and returns its return
value as a structured JSON result. `project` is an optional scope string
(default `""`). **Hans has no project concept** — `project` is only a
scope key, so the same name can hold different sources under different
scopes, and `""` is just the default scope.

Rules that keep stored functions contained:

- **Depth 0:** a stored function gets only the seven sandbox globals
  plus `args`. It has no `invoke_function`, `save_function`, `code`,
  `task`, `ui` or other session hooks, so it cannot call other stored
  functions, save new ones, or recurse.
- **Encrypted at rest:** the source is sealed with the owner's key and
  AEAD-bound to the username; a row copied to another user fails to open.
- **Validated names:** `name` must match
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; `project` is empty or the same
  charset up to 100 characters.
- **64 KiB source cap**, non-empty. Calls count against the normal
  per-user tool-call budget and timeout, and each call is tallied
  (`callCount` / `lastCalledAt` in the metadata).

Example — save once, then reuse it from an automation
([Automations](automations.md)):

```js
// POST /api/functions {"name":"count-lines","source":"const f = read_file({path: args.path}); return { lines: f.split('\\n').length };"}
// automation code action:
return { send: { prompt: "Log size check" }, state: invoke_function({ name: "count-lines", args: { path: "app.log" } }) };
```

### Utility functions: global and automation-bound (issue #68)

Persisted functions cover both readings of "utility function":

- **Global (per user/project):** save once under the default scope
  (`project: ""`) or a named scope, then call it from any chat `code`
  program or any automation you own. Example — a date/format helper:

  ```js
  // POST /api/functions {"name":"format-date","source":"return { iso: new Date(args.epochMs).toISOString(), label: String(args.label || '').trim() };"}
  // chat code tool:
  return invoke_function({ name: "format-date", args: { epochMs: 1765800000000, label: "  standup " } });
  ```

- **Automation-bound:** the *same* stored function, called from one
  automation's `code` action. The binding is the call site — there is no
  separate "automation function" type. The stored program does **not**
  see the automation's `state`, `now`, `runs` or create-time `args`
  unless the automation code passes them explicitly:

  ```js
  // automation code action (state/now/runs/args are automation globals here):
  const r = invoke_function({ name: "count-lines", args: { path: "app.log", since: state.since, now } });
  return { state: { ...state, lines: r.lines }, done: r.lines === 0 };
  ```

#### Known limits (documented decisions)

- **Depth 0:** stored functions cannot call `invoke_function` /
  `save_function` / `code` (no nesting, no recursion, no re-saving).
- **Seven globals only:** `shell`, `read_file`, `write_file`,
  `edit_file`, `list_files`, `glob`, `grep` — no code tool, no session
  hooks (`task`, `ui`, …), no automation state unless passed via `args`.
- **Source ≤ 64 KiB**, non-empty; names/projects validated as above.
- **`plan` has no `code` tool**, so it cannot save/invoke from chat.
- Invocation requires an allowed execution context (chat `code` tool or
  automation `code`) **and** `functions.enabled: true`; otherwise the
  call fails closed (`functions are disabled` / `403` on the API).
- The **caller's** username, tool-call rate limit, cancellation flag and
  kernel sandbox govern the run; saves/deletes are audited without
  source text.

Update check (#68, 2026-12-15): OpenCode's latest stable release is
still `v2.5.1` (2026-12-09), the #44 baseline — no migration needed.
Evidence: [docs/decisions.md](../decisions.md) §45.

Autonomous programs stay unattended: neither Code Mode nor stored
functions can touch the network except through `shell` under the sandbox
policy. Enforcement detail: [docs/architecture.md](../architecture.md).
