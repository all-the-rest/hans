# Session plugins (#142, #143)

Session plugins are the extensible surface for session mechanisms (the goal
mechanism is the first shipped plugin, `plugins/goal.ps`). A plugin can
register slash commands, keep per-session state, contribute a prompt section,
observe the end of a turn, add fields to the session view and expose an
owner-scoped RPC value.

## Where plugins live

A plugin is a **psychoscript program** with a manifest header, run by the
host in `src/psycho_plugin.rs`. psychoscript is already a Hans dependency
(`vendor/psychoscript`, also used by Code Mode and automations); there is no
dynamic library loading, no WASM and no additional crate.

Sources are loaded from two places:

- **Embedded**: `plugins/<name>.ps` in the repository, compiled into the
  binary with `include_str!` (see `EMBEDDED` in `src/psycho_plugin_loader.rs`).
  `plugins/goal.ps` (the shipped goal mechanism) and `plugins/example.ps`
  are embedded.
- **Operator directory**: `<db dir>/plugins/<name>.ps`. The directory is next
  to the SQLite database, so one deployment moves with one directory. It is
  optional; a missing directory means embedded sources only. The file stem
  must equal the manifest name. A directory file that is byte-identical to an
  embedded source is skipped, so `HANS_DB=./x.db` (operator directory =
  the repository's own `plugins/`) does not load the same plugin twice.

Both kinds go through the same manifest validation; a duplicate name or an
invalid plugin is a startup error. Native Rust plugins implementing
`SessionPlugin` can still be listed in `Plugins::builtin()`, but the shipped
mechanisms are psychoscript programs. Adding, removing or editing a `.ps` file
is **restart-only**: the registry is built once at startup (see
Enable/disable).

Core files:

| File | Contents |
|---|---|
| `src/plugins.rs` | `Capability`, `PluginManifest`, `PromptSection`, `SessionPlugin`, `PUBLIC_API_VERSION`, `builtin()` |
| `src/plugin_registry.rs` | the `Plugins` registry (re-exported from `plugins`) |
| `src/plugin_session.rs` | `PluginSession`, `PluginCommand`, `PluginTurn` |
| `src/plugin_state.rs` | encrypted per-session state storage (`session_plugin_state`) |
| `src/plugin_http.rs` | owner-scoped `GET /api/sessions/:id/plugins/{name}` |
| `src/config_plugins.rs` | strict `plugins` config block |
| `src/psycho_plugin.rs` | psychoscript runtime: manifest, entries, limits, hooks |
| `src/psycho_plugin_host.rs` | per-invocation `hans.*` host globals |
| `src/psycho_plugin_loader.rs` | source loading, compile cache, embedded directory |
| `plugins/example.ps` | embedded example plugin |

## Manifest

Every plugin returns one static manifest. For a psychoscript plugin it is the
first header line:

```js
// hans-plugin: {"name":"example","version":"1.0.0","apiVersion":"1","capabilities":["commands"],"entries":["command"]}
```

| Field | Meaning |
|---|---|
| `name` | Stable key: config name, command namespace, state row key and HTTP path segment (`[A-Za-z0-9._-]`, max 64). It must not start with a reserved core frame type (`done`, `error`, `user`, `assistant`, `step`, `tool_call`, `tool_result`, `note`, `goal`); the rule applies to the first dotted segment, so `session.created` is reserved through `session`. `goal` is the single owner-approved exception, because the goal mechanism is ported as the plugin that owns that frame namespace. |
| `version` | The plugin's own version string (informational; no ABI negotiation). |
| `apiVersion` | The `PUBLIC_API_VERSION` the plugin was written for. A newer version is refused at startup. |
| `description` | Short human-readable summary (optional). |
| `capabilities` | The declared capability names. Every hook is gated by it. |
| `entries` | The functions the source exports: `command`, `promptSection`, `afterTurn`, `rpc`, `pinsSession`. |
| `enabledByDefault` | Fallback when the operator config says nothing (optional, default `false`). |

Unknown manifest fields, unknown capabilities and unknown entries are startup
errors. A capability that needs an entry (`commands`, `promptSection`,
`turnHook`, `rpc`) must list it, and an entry must have its capability.

## Enable/disable

The block is keyed by manifest name:

```json
{
  "plugins": {
    "example": { "enabled": true }
  }
}
```

- Absent block or absent `enabled`: the manifest's `enabledByDefault` wins.
- Unknown plugin name, unknown key or a non-boolean `enabled` is a startup
  error (fail closed, like the other config blocks).
- The registry is built when the app starts; a `plugins` config change is
  **restart-only**. A config reload still validates it and reports
  `restart-required` instead of applying it.
- A disabled plugin is inert: no command, no prompt section, no turn hook, no
  RPC (`404`), and its program is not compiled or executed. Its stored state is
  **not** deleted; re-enabling sees it again. While disabled, that state still
  pins session retention conservatively (no plugin code runs to release it).

## Capability / permission model

The manifest uses these camelCase names; the table maps each to its Rust
variant.

| Capability | Rust variant | Gates |
|---|---|---|
| `commands` | `Capability::Commands` | Slash commands on the command endpoint and in `/help`. |
| `sessionState` | `Capability::SessionState` | `hans.state.*`, `pinsSession`, and the Rust `PluginSession` state helpers for this plugin's own row. |
| `promptSection` | `Capability::PromptSection` | `promptSection(state)` and its prompt block. |
| `turnHook` | `Capability::TurnHook` | `afterTurn(ctx)` after a successful turn, including `hans.enqueue`. |
| `rpc` | `Capability::Rpc` | `rpc(method, params)` and `GET /api/sessions/:id/plugins/{name}`. |
| `sandboxExec` | `Capability::SandboxExec` | `hans.exec(command)` in a command or turn entry: running owner commands in the normal sandbox. |
| `audit` | `Capability::Audit` | `hans.audit(action)`: writing a namespaced audit row for a plugin action. |
| `emit` | `Capability::Emit` | `hans.note(text)` and `hans.emit(frame)`: transcript notes and client events. |
| `sessionView` | `Capability::SessionView` | Extra owner-only fields in `GET /api/sessions/:id`, from the `get` RPC (requires `rpc`). |

A hook that is implemented without its capability is never called. Host
functions of undeclared capabilities are **absent** (`typeof hans.exec ===
"undefined"`), not functions that refuse. Helpers that need a capability
return an error instead of silently doing nothing.

Capabilities are an **API contract, not a sandbox between plugins**: every
plugin runs in the same trusted host process. They document what a plugin may
reach and keep a plugin from accidentally using a surface it did not declare.
Owner isolation is enforced by the data model, not by capabilities: state is
sealed to the session owner, commands and RPC only run for the owner.

## Versioning

`plugins::PUBLIC_API_VERSION` is the version of the plugin contract (`"1"`).
Additive changes keep the number; a breaking change to the trait, manifest,
host globals or state/HTTP contract bumps it. Every manifest names the version
it targets (`apiVersion`) and a manifest newer than the host is refused at
startup. A plugin's own `version` is independent and informational.

## Runtime contract

One plugin source plus a fixed dispatcher is compiled once and cached; every
event runs one entry as a fresh psychoscript program with JSON arguments:

| Entry | Called as | Must return |
|---|---|---|
| `command` | `command(args, ctx)` | `null` |
| `promptSection` | `promptSection(state)` | `null` or a prompt string |
| `afterTurn` | `afterTurn(ctx)` | `null` |
| `rpc` | `rpc(method, params)` | any JSON value |
| `pinsSession` | `pinsSession(state)` | a boolean |

Rules:

- **No live callbacks across runs.** Function values cannot leave a run, so
  the host never holds a plugin function between events. State lives in the
  host store; each entry starts from a fresh program.
- **Only declared globals.** The `hans` object contains `session` (read-only
  `{id, agent}`) plus the functions of the declared capabilities. A command
  gets `hans.exec` only with `sandboxExec`; a turn gets `hans.enqueue` only
  with `turnHook`; `hans.state` only with `sessionState`, and so on. A function
  with no reachable effect is absent, not a function that refuses: in
  particular `hans.emit` only exists where an event sink does (command and
  turn), never in `promptSection` or the `get` RPC.
- **Limits.** Each invocation runs with the configured code limits: CPU
  timeout, heap, output bytes and value depth (from the sandbox's Code Mode
  limits, with safe defaults). A timeout or an oversized result is an error.
- **Fail-soft at the edges.** A command error is an `error` SSE frame on the
  command stream; a turn-hook error is a sanitized note in the transcript and
  on the SSE stream (the turn never fails); an RPC error is a fixed HTTP
  `500`; a failing prompt section or session-view field is skipped. Console
  output (`console.log`) is forwarded to the server log, never to the client.
- **No ambient access.** A plugin cannot read files, open sockets, spawn
  processes or start timers. Everything goes through the host functions:
  `hans.exec` uses the owner's normal sandbox policy, state is this plugin's
  own row, and notes/events/audit rows are attributed to the session owner.

### Host functions

Only functions of declared capabilities exist; signatures and returns:

| Function | Capability | Returns |
|---|---|---|
| `hans.session` | always | Read-only `{id, agent}`. |
| `hans.state.load()` | `sessionState` | The plugin's own JSON state, or `null`. |
| `hans.state.loadStamped()` | `sessionState` | `{state, stamp}`, or `null` without a row. |
| `hans.state.save(value)` | `sessionState` | The new numeric version stamp. |
| `hans.state.saveIfCurrent(value, expectedStamp)` | `sessionState` | The new stamp, or `null` when the row changed (or was cleared) since the read. |
| `hans.state.clear()` | `sessionState` | `undefined`; leaves a tombstone so stamps stay monotonic. |
| `hans.note(text)` | `emit` | `undefined`; writes a transcript note. |
| `hans.emit(frame)` | `emit` | `undefined`; frame rules below. |
| `hans.audit(action)` | `audit` | `undefined`; action is namespaced `plugin.<name>.` and bounded. |
| `hans.exec(command, {maxBytes})` | `sandboxExec` | `{code, stdout, stderr, truncated}` from the owner's sandbox. |
| `hans.enqueue(prompt)` | `turnHook` | The queued prompt id. At most one per invocation; a second throws. Available in a turn hook and in a command of a plugin that declares `turnHook`. |
| `hans.enqueueIfCurrent(prompt, expectedStamp, state)` | `turnHook` + `sessionState` | One transaction: insert the queue entry and save `state` only if the row still has `expectedStamp`. Returns `{id, stamp}`, or `null` on a stale stamp (nothing is queued); a full queue throws. |

`hans.exec` runs under the same timeout, output cap and sandbox policy as an
owner command. The optional second argument is `{maxBytes: <positive
integer>}`: it lowers the output cap for this call only (the sandbox's
`maxOutputBytes` remains the ceiling, a larger value is clamped down), so a
plugin that only stores an excerpt never imports more than it needs. In a turn
hook it also receives the turn's cancellation token, so cancelling the turn
stops a running command. The synchronous command endpoint has no cancellation
token, so a plugin command's `hans.exec` runs to its timeout; that is the
documented limitation.

`hans.enqueue` is capped at one prompt per turn-hook invocation so a plugin
cannot sustain an endless paid turn loop by enqueueing another prompt every
turn. A mechanism that needs several rounds keeps its own round counter
(`maxRounds` in the goal port) and the queue depth cap still applies.

### Frames

A plugin frame must stay in the plugin's own type namespace:

- `frame.type` must be exactly the plugin name or start with `<name>.`.
- A frame under `<name>.<sub>` gets `plugin: <name>` injected by the host; a
  plugin-supplied `plugin` field is overwritten.
- A frame whose type is exactly the plugin name is the plugin's own
  top-level frame and passes through unchanged. This is what keeps the goal
  plugin's `{"type":"goal","goal":...}` frame byte-identical to the
  pre-plugin one.
- Reserved core types (`done`, `error`, `user`, `assistant`, `step`,
  `tool_call`, `tool_result`, `note`, `goal`) are rejected outside the
  plugin's own name, and manifest names are validated against the same list
  at load. No plugin can impersonate a core event.

Audit actions are prefixed `plugin.<name>.`.

### Complete example plugin

```js
// hans-plugin: {"name":"example","version":"1.0.0","apiVersion":"1","description":"Example plugin exercising every capability","capabilities":["commands","sessionState","promptSection","turnHook","rpc","sandboxExec","audit","emit","sessionView"],"entries":["command","promptSection","afterTurn","rpc","pinsSession"]}

function command(args, ctx) {
  const state = hans.state.load() || { count: 0 };
  const count = state.count + 1;
  hans.state.save({ count: count, last: args });
  hans.audit("command");
  hans.note("example: command #" + count + " (" + args + ") for " + ctx.session.agent);
  hans.emit({ type: "example", count: count });
  if (args.indexOf("exec ") === 0) {
    const result = hans.exec(args.slice(5));
    hans.note("example: exec exit " + result.code + ": " + result.stdout.trim());
  }
}

function promptSection(state) {
  if (!state) {
    return null;
  }
  return "The example plugin has seen " + (state.count || 0) + " command(s).";
}

function afterTurn(ctx) {
  const state = hans.state.load() || { count: 0 };
  state.turns = (state.turns || 0) + 1;
  hans.state.save(state);
  hans.note("example: turn finished for " + ctx.session.id);
  if (state.turns === 1) {
    hans.enqueue("example: follow up after the first turn");
  }
}

function rpc(method, params) {
  if (method !== "get") {
    throw new Error("unknown method: " + method);
  }
  return { state: hans.state.load(), agent: hans.session.agent, params: params };
}

// Optional retention pin: while this is true the session is kept.
function pinsSession(state) {
  return !!state && state.pin === true;
}
```

Enable it with `{"plugins":{"example":{"enabled":true}}}`.

## State storage

Plugins with `SessionState` share one table:

```sql
session_plugin_state(
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  plugin TEXT NOT NULL,
  owner TEXT NOT NULL,
  state TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(session_id, plugin)
)
```

plus `session_plugin_state_seq(session_id, plugin, updated_at)`, a tombstone
of the last stamp handed out.

- **Encryption**: `state` is ChaCha20-Poly1305 sealed with the session owner's
  key; the AEAD namespace binds owner, session and plugin name
  (`plugin:<session>:<plugin>`). A row copied to another owner, session or
  plugin fails to decrypt.
- **Owner check**: the row owner must be the session owner; a mismatch is an
  error, never silently read as the session's state.
- **Hard errors**: a corrupt or undecryptable row is an error, never "absent".
  A plugin never silently starts from a blank state over damaged data.
- **Size bound**: `MAX_PLUGIN_STATE_BYTES` (64 KiB) of serialized JSON is
  validated before encryption; an oversized write is rejected and leaves the
  previous value untouched.
- **Versions**: every write gets a strictly monotonic `updated_at`, kept
  monotonic across `clear` by the tombstone. `hans.state.save` returns the new
  stamp; `hans.state.loadStamped` returns `{state, stamp}`;
  `hans.state.saveIfCurrent(value, expected)` only writes when the row still
  has that stamp, so an owner's clear or newer write can never be undone by a
  result computed from stale state.
- **Retention / wipe**: state lives exactly as long as its session
  (`ON DELETE CASCADE`) and is deleted with the owner's rows on user wipe. It
  is not archived separately. A plugin whose state pins the session (for
  example an active mechanism) blocks session retention; unknown plugin state
  fails closed and keeps the session. `hans keys rotate` re-encrypts the rows
  with the rest of the database.
- **No migration**: the AEAD namespace changed during the unreleased stage-1
  work. No released build ever wrote the old namespace, so there is no
  migration; a development row under it fails to decrypt and must be cleared.
  The one exception is the core `session_goals` table from before #144: with a
  key configured, the server moves it into `session_plugin_state` and drops it
  once (a conflicting or corrupt row aborts the open instead).

## Surfaces

- **Commands**: `POST /api/sessions/:id/command` resolves core commands first,
  then commands of enabled plugins. `/help` lists core commands, then plugin
  commands. The invocation is written to the transcript as a `command` row, as
  before. A psychoscript plugin registers **exactly one** command, named after
  its manifest (`/example`); there is no `hans.commands.register`. Dispatch is
  by plugin identity through `Plugins::run_command`, so a native
  `CommandSpec::run` is ignored for plugin commands (it is `None` for
  psychoscript commands).
- **Prompt**: on every model step the enabled plugins' sections are appended
  to the system prompt after the core and owner sections, in registry order
  (the shipped goal plugin is one of them). Sections are text only: they never
  change the tool catalogue, permissions or sandbox policy. A failing section
  is skipped, not fatal.
- **Turn**: after a successful turn every enabled turn-hook plugin runs in
  registry order; the goal plugin's automatic verification is one of them. Its
  frames are emitted before the single terminal `done`. A plugin error becomes
  a `note` in the transcript and on the SSE stream; it never fails the turn.
- **RPC**: `GET /api/sessions/:id/plugins/{name}` (authenticated, owner-only,
  rate-limited per user) maps to `rpc(method, params)` with method `get` and
  empty params, and returns the plugin's JSON unchanged. The `get` binding set
  is read-only: session facts plus `state.load`/`loadStamped`, no writes or
  side effects. A foreign or unknown session, an unknown or disabled plugin and
  a plugin without `rpc` are all a uniform `404`. A plugin error is a fixed
  `500 plugin request failed`; details never reach the response.
- **Session view**: for the owner, `GET /api/sessions/:id` gains one field per
  enabled session-view plugin, keyed by plugin name and computed from its `get`
  RPC. Core fields (including `pendingAutomations`) are inserted first, so a
  plugin can add a field but never replace one; a failing third-party plugin is
  skipped. A field is present and explicitly `null` when its `get` RPC returns
  `null`: null is a value, not an omission (the generic rule; it was the
  pre-plugin `goal: null` contract). A failing goal view is a `500` for the
  owner and for shared readers instead of a masked `null`, so `null` keeps
  meaning "no goal". The
  owner payload always carries `goal` (explicit `null` when absent, as before
  the port). For shared readers only the `goal` compatibility field is
  projected; every other plugin field stays owner-only, and an absent goal is
  again an explicit `null`.

## How to add a plugin

1. Write `plugins/<name>.ps` (operator-installed plugins go to
   `<db dir>/plugins/<name>.ps`) with a manifest header and the entries for
   exactly the capabilities you declare.
2. Keep top-level code to declarations: the host probes the source once with
   no capability globals bound.
3. Use only the `hans.*` functions of your capabilities; never assume another
   plugin's state or a caller-supplied identity.
4. Set `enabledByDefault` deliberately (a mechanism that changes turns should
   default on only with an owner decision) and document the enable snippet.
5. Test the plugin's commands, state, prompt section, turn hook, RPC and
   session view with the registry helpers; keep owner isolation in the tests.
