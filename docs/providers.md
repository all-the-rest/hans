# Providers: status and runtime credential configuration (issue #60)

Hans onboarding is **API-key-only**. There is no OAuth/device flow in Hans;
OpenChat hides the OAuth path when its backend is Hans and walks the owner
through entering an API key instead. API keys can be configured at startup
in `hans.json` (or via legacy env overrides) **or** rotated at runtime by
an admin through the endpoints below.

## Sanitized provider status

`GET /api/me` (any authenticated user) includes:

```jsonc
{
  "providers": {
    "models": [
      {"id": "m1", "label": "m1", "kind": "openai",
       "hasApiKey": true, "configured": true, "default": true}
    ],
    "decision": {"configured": true, "hasApiKey": true, "kind": "fake"},
    "opencode": {"configured": true, "reachable": true, "version": "1.2.3"}
  }
}
```

- `hasApiKey` is a boolean only. Key material and base URLs are **never**
  returned by any endpoint (a base URL can embed credentials).
- `configured` means usable without network access: remote kinds
  (`openai`/`anthropic`/`system-one`/`jev`) need a non-empty key; `fake`
  is always configured; `none` never is; `opencode` needs baseUrl + model
  (its key is optional). `/api/me` filters models by `allowedUsers` and
  reports OpenCode reachability from the last handshake/probe cache.
- `GET /api/admin/providers/status` (admin only) lists every model and
  actively probes each configured OpenCode provider (`GET {base}/version`,
  2 s cap) for `reachable`/`version`.
- `hans doctor` reports the same sanitized status — a runtime-configured
  provider looks identical to a file-configured one (it loads the config
  file, so a key written by the admin API shows up the same way). Doctor
  probes OpenCode explicitly; it never prints keys or base URLs.

## Runtime credential configuration (admin only)

| Route | Effect |
|---|---|
| `PUT /api/admin/providers/{modelId}/key` `{"apiKey": "..."}` | Set/rotate the model's provider key. |
| `DELETE /api/admin/providers/{modelId}/key` | Revoke: the model becomes unconfigured. |

Rules:

- **Admin role required** (`403` for everyone else, checked before any
  other handling). Attempts are rate-limited per user (10/min → `429`).
- The body is strict: exactly `{"apiKey": string}`, non-empty, ≤ 4096
  bytes, no control characters; unknown keys or bad shapes are `400`.
  Unknown model ids are `404`. Only the apiKey can change at runtime —
  kind/baseUrl/model edits stay operator file changes.
- The key is **written through atomically to the operator config file**
  (`0600`, temp file + rename, unknown fields preserved): legacy root
  `provider`, `providers.<name>`, or an inline `models[i].provider`,
  whichever backs the model. All models sharing that provider pick the
  key up together. The change is **applied live** to the provider
  registry (including a shared `providers.decision` instance), so the
  next turn uses it with no restart; the file carries it across restarts.
- `DELETE` writes an explicit `"apiKey": ""`. That is a valid
  unconfigured state: the model loads, reports `configured: false`, and
  turns answer with the existing "No model provider is configured…"
  guidance. (An *absent* apiKey on a remote provider is still a startup
  error, fail-closed as before.)
- If the config file path is unavailable, the routes answer
  `409 runtime configuration is unavailable`. If the (legacy) provider key
  is managed by the environment (`HANS_API_KEY` / `HANS_PROVIDER*` set),
  they answer `409 provider key is managed by the environment` and write
  nothing. (`providers`/`models` mode has no env overrides.)
- Audit records `provider.key_set` / `provider.key_clear` with the model
  id only. The key never appears in responses, logs, audit rows, or bus
  events — this is covered by marker-secret tests.

## Model-specific prompt guidance

The base system prompt and every sandbox/network/shared-folder/subagent
sentence stay shared across models. On top of the per-agent addendum, Hans
appends one short **family guidance** paragraph selected from the effective
model resolved for the turn (the guidance is rebuilt on every step, so a
session model switch applies on the next turn and subagents use their own
resolved model):

- Matching is a case-insensitive **substring** on the configured upstream
  model id (`providers.*.model` / `models[i].model`); if it does not
  match, the model entry's catalogue `id` (alias) is tried with the same
  rules. Longest matching pattern wins; on equal length a rule with a
  provider criterion (the provider kind: `openai`, `anthropic`, …) beats a
  provider-agnostic one, then table order breaks ties. Built-in patterns
  in v1: `gpt-` (GPT family), `claude` (Claude family), `kimi` (Kimi
  family). Exact rules are expressed as the full model id plus the
  provider and win through the same length ranking.
- An unknown model / `None` gets no guidance: the prompt is byte-identical
  to the pre-guidance prompt.
- `models[i].promptGuidance` (optional string, at most 4000 characters,
  no control characters other than newline/tab; trimmed; empty or
  whitespace-only means no override) replaces the selected built-in
  layer for that model entry completely. It is
  server-side prompt text and is **not** returned by `/api/models`,
  `/api/me` or provider status. Changing `models[i].promptGuidance` for the
  turn's resolved model via `POST /api/admin/config/reload` applies to the
  next model step; a switch to another model entry applies on the next turn,
  when the turn's model is resolved.

```jsonc
"models": [
  {"id": "my-gpt", "provider": "remote", "model": "gpt-6.3-astra",
   "promptGuidance": "Custom collaboration guidance for this model."}
]
```

Family guidance is appended below the base prompt and agent addendum and
above the sandbox block; it is guidance only and can never widen tools,
permissions or sandbox policy.

## Threat note

- The caller must hold the **admin role**, which is operator-equivalent.
- Transport: trusted proxy or loopback/container network only, with TLS
  terminated at the reverse proxy in front of Hans (the key travels in the
  request body). Do not expose these routes on plain-HTTP public listeners.
- The config file stays `0600`; anyone who can read it already owns the
  deployment. Rate limiting bounds online guessing of the endpoint, not
  of the provider key itself.
- Rotation = `PUT` a fresh key (old key revoked at the provider first if
  it leaked). Revocation = `DELETE`, which also unconfigures the model
  until a new key is set.
- OAuth is not implemented; client apps must not offer it against a Hans
  backend.

### Installation default model

`GET /api/admin/models/default` returns the installation default as `{modelId}`
(or null). `PUT` accepts exactly `{modelId: string}` and selects an existing
configured model available to the administrator. The default is persisted and
applies to newly created sessions that do not explicitly select another model.
Existing explicit session choices and per-user catalogue restrictions remain
unchanged. A conflicting on-disk configuration requires a reload first. The
endpoint is admin-only and does not discover models or change provider keys.
