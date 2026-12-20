# Session plugins (#142)

Session plugins are the extensible surface for session mechanisms (the goal
mechanism is the first planned plugin, ported in a later stage). A plugin can
register slash commands, keep per-session state, contribute a prompt section,
observe the end of a turn and expose an owner-scoped RPC value.

## Where plugins live

Plugins are **built-in Rust modules compiled into the `hans` binary**. There is
no dynamic loading, no WASM, no plugin file on disk and no new dependency:
adding a plugin means adding a module, implementing `SessionPlugin` and listing
it in `Plugins::builtin()` in `src/plugins.rs`. The registry order of that list
is the order hooks run in.

Core files:

| File | Contents |
|---|---|
| `src/plugins.rs` | `Capability`, `PluginManifest`, `PromptSection`, `SessionPlugin`, the `Plugins` registry, `PUBLIC_API_VERSION`, `builtin()` |
| `src/plugin_session.rs` | `PluginSession` (state/audit helpers) and `PluginTurn` (sandbox/emit), re-exported from `plugins` |
| `src/plugin_state.rs` | encrypted per-session state storage (`session_plugin_state`) |
| `src/plugin_http.rs` | owner-scoped `GET /api/sessions/:id/plugins/{name}` |
| `src/config_plugins.rs` | strict `plugins` config block |

## Manifest

Every plugin returns one static manifest:

| Field | Meaning |
|---|---|
| `name` | Stable key: config name, command namespace, state row key and HTTP path segment (`[A-Za-z0-9._-]`). |
| `version` | The plugin's own version string (informational; no ABI negotiation). |
| `description` | Short human-readable summary. |
| `capabilities` | The declared `Capability` list. Every hook is gated by it. |
| `enabled_by_default` | Fallback when the operator config says nothing. |

## Enable/disable

The block is keyed by manifest name; today `builtin()` is empty, so the
example shows the shape for the goal plugin that lands in a later stage:

```json
{
  "plugins": {
    "goal": { "enabled": false }
  }
}
```

- Absent block or absent `enabled`: the manifest's `enabled_by_default` wins.
- Unknown plugin name, unknown key or a non-boolean `enabled` is a startup
  error (fail closed, like the other config blocks).
- The registry is built when the app starts; a `plugins` config change is
  **restart-only**. A config reload still validates it and reports
  `restart-required` instead of applying it.
- A disabled plugin is inert: no command, no prompt section, no turn hook, no
  RPC (`404`). Its stored state is **not** deleted; re-enabling sees it again.

## Capability / permission model

| Capability | Gates |
|---|---|
| `Commands` | Slash commands on the command endpoint and in `/help`. |
| `SessionState` | `PluginSession::load/load_stamped/save/save_if_current/clear` for this plugin's own row. |
| `PromptSection` | `prompt_section()` and its prompt block. |
| `TurnHook` | `after_turn()` after a successful turn, including emitting client events. |
| `Rpc` | `rpc()` and `GET /api/sessions/:id/plugins/{name}`. |
| `SandboxExec` | `PluginTurn::sandbox()`: running owner commands in the normal sandbox. |
| `Audit` | `PluginSession::audit()`: writing an audit row for a plugin action. |

A hook that is implemented without its capability is never called. Helpers
that need a capability return an error instead of silently doing nothing.

Capabilities are an **API contract, not a sandbox between plugins**: all
plugins are compiled into the same trusted binary. They document what a plugin
may reach and keep a plugin from accidentally using a surface it did not
declare. Owner isolation is enforced by the data model, not by capabilities:
state is sealed to the session owner, commands and RPC only run for the owner.

## Versioning

`plugins::PUBLIC_API_VERSION` is the version of the plugin contract (`"1"`).
Additive changes keep the number; a breaking change to the trait, manifest or
state/HTTP contract bumps it. Because plugins are compiled in, there is no ABI
handshake at runtime - the constant documents what plugin code and API clients
can rely on. A plugin's own `version` is independent and informational.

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

- **Encryption**: `state` is ChaCha20-Poly1305 sealed with the session owner's
  key; the owner name is the associated data. `load` decrypts with the row's
  owner. A copied or tampered row fails to decrypt.
- **Hard errors**: a corrupt or undecryptable row is an error, never "absent".
  A plugin never silently starts from a blank state over damaged data.
- **Size bound**: `MAX_PLUGIN_STATE_BYTES` (64 KiB) of serialized JSON is
  validated before encryption; an oversized write is rejected and leaves the
  previous value untouched.
- **Versions**: every write gets a strictly monotonic `updated_at`.
  `save` returns the new stamp; `load_stamped` returns value and stamp;
  `save_if_current(value, expected)` only writes when the row still has that
  stamp, so an owner's clear or newer write can never be undone by a result
  computed from stale state.
- **Retention / wipe**: state lives exactly as long as its session
  (`ON DELETE CASCADE`) and is deleted with the owner's rows on user wipe. It
  is not archived separately. `hans keys rotate` re-encrypts it with the rest
  of the database.

## Surfaces

- **Commands**: `POST /api/sessions/:id/command` resolves core commands first,
  then commands of enabled plugins. `/help` lists core commands, then plugin
  commands. The invocation is written to the transcript as a `command` row, as
  before.
- **Prompt**: on every model step the enabled plugins' sections are appended
  to the system prompt **after** the goal section. Sections are text only:
  they never change the tool catalogue, permissions or sandbox policy. A
  failing section is skipped, not fatal.
- **Turn**: after a successful turn, core goal auto-verification runs first,
  then every enabled `TurnHook` plugin. A plugin error becomes a `note` in the
  transcript and on the SSE stream; it never fails the turn.
- **RPC**: `GET /api/sessions/:id/plugins/{name}` (authenticated, owner-only)
  maps to `rpc(session, "get", {})` and returns the plugin's JSON unchanged.
  A foreign or unknown session, an unknown or disabled plugin and a plugin
  without `Rpc` are all a uniform `404`. A plugin error is a fixed `500
  plugin request failed`; details never reach the response.

## How to add a plugin

1. Add a module (for example `src/plugins/goal.rs`) with a `static
   PluginManifest` and a type implementing `SessionPlugin`.
2. Override only the hooks you need and declare exactly their capabilities.
3. Register the instance in `Plugins::builtin()`.
4. Set `enabled_by_default` deliberately (a mechanism that changes turns
   should default on only with an owner decision).
5. Test the plugin's commands, state, prompt section, turn hook and RPC with
   the registry helpers; keep owner isolation in the tests.
