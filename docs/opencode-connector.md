# OpenCode connector (issue #50)

Hans can use an operator-run [OpenCode](https://opencode.ai) server as a
model provider: Hans keeps auth, per-user isolation, session bookkeeping,
quotas/rate limits and audit; OpenCode runs its own agent/tool loop behind
that surface. This is the execution backend intended for OpenChat.

## Attachment modes evaluated

| Mode | How | Effort | Isolation | Streaming | Session mapping |
|---|---|---|---|---|---|
| ACP (`opencode acp`) | Hans spawns OpenCode as a subprocess and speaks Agent Client Protocol (`session/new`, prompt, updates). | High: subprocess lifecycle, ACP client, update translation, crash/backoff handling. | Best fit long-term: the subprocess could be started inside the Hans sandbox per user, so its writes obey Landlock/UID rules. | Native ACP updates (text, tool calls) map onto Hans deltas. | Hans session ↔ ACP session id, created per Hans session. |
| Server API (`opencode serve`) | Hans calls the HTTP Server-API of an operator-managed `opencode serve` process. | Low: one HTTP provider kind, no process management in Hans. | Weaker: OpenCode runs **outside** the Hans Landlock sandbox (its own process, user, filesystem view) unless the operator confines the serve process. Hans never grants it more rights than the Hans session, but Hans also cannot enforce kernel rules inside it. | JSON reply or SSE deltas; both handled. | Hans session ↔ OpenCode session id, cached per Hans session; recreated once on 404/410. |
| CLI (`opencode run`) | Hans shells out per prompt. | Low to start, high to make usable. | Same external-process caveat as Server API, plus shell-quoting/argv surface. | No clean incremental stream; output arrives at process end (or unstructured). | No session concept to map; history would have to be resent/replayed. Not used. |

**Recommendation (implemented): Server API as the first cut**, fail-closed
and explicit-only. ACP is deferred: the trigger to revisit it is "the
OpenCode tool loop must run inside the Hans sandbox instead of an external
serve process". CLI delegation is not used by this implementation (no clean
streaming or session mapping).

## Configuration

```jsonc
{
  "providers": {
    "oc": {
      "type": "opencode",
      "baseUrl": "http://127.0.0.1:4096",   // required, http(s), no URL credentials
      "model": "provider/model-id",          // required (or supplied by the models entry)
      "apiKey": "",                          // optional bearer token; never auto-discovered
      "timeoutMs": 120000,
      "allowedUsers": ["alice"]              // optional, same semantics as other providers
    }
  },
  "models": [{ "id": "oc1", "provider": "oc", "default": true }]
}
```

Hans never starts, installs, or discovers an OpenCode binary. Without an
explicitly configured `opencode` provider, no connector code path runs and
behaviour is exactly as before.

### Wire contract used

- `GET {base}/version` → `{"version": "..."}` (status probe only;
  `GET {base}/config` is tried once as a fallback).
- `POST {base}/session` `{"title":"hans"}` → `{"id": "..."}`.
- `POST {base}/session/{id}/message`
  `{"parts":[{"type":"text","text":...}],"model":"<configured model>"}`;
  chat turns also send `x-opencode-session: <Hans session key>` (the
  OpenCode session itself stays in the URL path). The prompt text is the
  system messages plus the latest user message,
  bounded to 128 KiB. The reply may be a JSON assistant message
  `{info, parts:[{type:"text"|"reasoning"|"tool", ...}], usage?}` or an SSE
  stream of `text.delta` / `reasoning.delta` / `tool.args` / `tool.call` /
  `usage` / `done` frames (or `[DONE]`).
- `POST {base}/session/{id}/abort` — best-effort on cancellation; the turn
  then fails with `aborted`.

Text/reasoning/tool-argument progress maps to Hans streaming deltas with
monotonic ordinals; usage is normalised through the shared usage parser.
**OpenCode owns its tool loop:** tool parts/events surface as visibility
deltas only — Hans never dispatches OpenCode tool calls, so nothing executes
twice. Errors are sanitized to a fixed message plus the HTTP status, a
classified upstream code and a numeric retry hint; the base URL, body text
and apiKey never appear in errors (or in status payloads).

## Trust boundaries

- Hans-side controls still apply: authentication, owner-scoped sessions,
  `allowedUsers`, message/tool rate limits, quotas, and audit.
- OpenCode executes its own tool loop in its own process. Unless the
  operator runs `opencode serve` confined (dedicated UID, restricted
  workspace view, network policy), Hans' Landlock/seccomp sandbox does
  **not** cover what OpenCode reads, writes, or connects to. Treat the
  serve process as a trusted execution machine for the users allowed to
  use the model, and point it at a workspace you intend that user to reach.
- The optional bearer `apiKey` is sent as `Authorization: Bearer ...` only
  when configured. Prefer loopback/container-network placement or TLS at a
  reverse proxy; never put credentials in `baseUrl` (rejected at load).

## Status

`GET /api/me` reports the connector from cached handshake state (no network
traffic). `GET /api/admin/providers/status` (admin only) and `hans doctor`
actively probe `GET {base}/version` with a 2 s cap and report
`configured` / `reachable` / `version` — never the base URL or key. See
`docs/providers.md`.

## Limitations and rollback

- One prompt text per turn (system + latest user); OpenCode-side session
  history carries the rest. Multi-part/attachment prompts are not mapped.
- The serve API shape is matched as documented above and pinned by fake
  server tests (`tests/opencode_connector.rs`); OpenCode API drift surfaces
  as sanitized connector errors, not crashes.
- Rollback: remove the `opencode` provider/model from `hans.json` (or point
  the model at another provider). No data migration is involved; existing
  Hans sessions/messages are unaffected.
