# Persistent KV storage for psychoscript (#67)

Automations and chat `code` programs can persist structured values in a
per-user key-value store — the analogue of `localStorage` for the
confined psychoscript VM. The automation `state` run contract
(`{state, now, runs, args}`) is unchanged; KV storage is additive
alongside it. There is no TTL/expiry and no sharing between users.

## Namespaces

Every row lives in exactly one namespace under its owner:

| Namespace | Who reaches it |
|---|---|
| the automation id (`aut_…`) | that automation's `code` actions only |
| `global` (reserved) | all of the owner's automations and chat `code` programs |

The namespace is never a user-supplied parameter. Automation-scoped
globals take it from the running automation; global globals take it from
the session/automation owner. There is no username argument anywhere,
so there is no path to another user's storage.

Deleting an automation deletes all rows of its namespace in the same
transaction (fail-closed: a foreign delete changes nothing). The
`global` namespace survives automation deletes and is cleaned up over
HTTP (below). Automation ids are random and never reused, so a later
automation never inherits a deleted one's namespace.

## Psychoscript globals

| Global | Effect | Returns |
|---|---|---|
| `storage_get(key)` | read from the running automation's namespace | value or `null` |
| `storage_set(key, value)` | write any JSON-serializable value | `true` |
| `storage_delete(key)` | delete one key | `true` if it existed |
| `storage_keys()` | list the automation namespace | sorted string array |
| `storage_global_*` | same four operations on `global` | same |

Context rules:

- Automation `code` actions get all eight globals.
- The chat `code` tool (`general`/`build`) gets all eight, but the
  automation-scoped four fail closed with
  `storage_get requires an automation context` (no silent fallback to
  `global`); the explicit `storage_global_*` four work against the
  session owner's `global` namespace.
- `plan` has no `code` tool and therefore no storage access at all.
- Stored functions (`invoke_function`, depth 0) get none of the storage
  globals either — only the seven sandbox globals, like before.
- Callbacks are rate-limited in the shared `tools:<username>` bucket
  like every other host call. Arity/type problems are `TypeError`s;
  disabled storage, limit violations and store errors are `ToolError`s.
  No failed call writes partially, and no error message contains a
  stored value.

Values are stored as compact JSON (`serde_json::to_string`), so
objects, arrays, strings, numbers, booleans and `null` round-trip
unchanged. Keys must match `^[A-Za-z0-9._-]{1,128}$`.

## Limits and the feature flag

Storage is **disabled by default**, like `functions` and
`automations`: with `storage.enabled` absent or `false` every global
fails with `storage is disabled` and the HTTP routes answer `403`.

```json
"storage": {
  "enabled": false,
  "maxValueBytes": 65536,
  "maxKeysPerNamespace": 200,
  "maxTotalBytesPerUser": 1048576
}
```

The block is strict: unknown keys, wrong types and out-of-range values
(`maxValueBytes` 1..=1048576, `maxKeysPerNamespace` 1..=10000,
`maxTotalBytesPerUser` 1..=67108864) are config errors. Budgets count
the serialized JSON bytes of the value. The key-count and total-bytes
checks run inside the write transaction (replacing a key swaps its old
size out of the total), so concurrent writers cannot race past a cap.
Exceeded limits are clean errors — nothing is truncated and the
previous value stays in place.

## At rest

Table `kv_store` (module `src/kv_store.rs`, registered in
`Store::open`'s schema setup like `user_functions`):
`id`, `username`, `namespace`, `key`, sealed `value`, plaintext
`value_bytes` (for budget accounting), `created_at`, `updated_at`, with
`UNIQUE(username, namespace, key)`. Every query filters on the owner.

Values are sealed with the owner's key and an AEAD associated data of
`hans1:<username>:<namespace>` (`Crypto::encrypt_ns`), so a row copied
to another user **or renamed into another namespace** fails to decrypt.
`hans keys rotate` re-encrypts KV values in the same transaction as
everything else (`kv_store::rekey`).

## HTTP cleanup (global namespace only)

Authenticated, owner-scoped; disabled storage answers fixed `403`.

- `GET /api/storage/global` — `{"data": [{key, namespace, createdAt,
  updatedAt}]}` oldest-first, then key. Values are never read or
  returned.
- `DELETE /api/storage/global/:key` — `200 {"ok": true}`; unknown key
  answers fixed `404` (foreign keys are indistinguishable); malformed
  keys answer `400`.
- `POST /api/storage/global/purge` — deletes all of the caller's global
  keys, answers `200 {"purged": n}`; other users and automation
  namespaces are untouched.

Audit actions are `storage.global.list`, `storage.global.delete`
(`global:<key>`) and `storage.global.purge` (`global:<count>`) —
namespace/key names only, never values.

There is deliberately no public or anonymous KV API and no HTTP view of
automation namespaces (default scope of #67); automation namespaces end
with their automation.
