# Browser client protocol (#154)

Stable wire contract for clients that display or drive the owner browser
surface: the bundled web UI, Rune clients, scripts and external third-party
clients such as an OpenCode plugin. `protocol: 1` appears in the browser
attach response and in the live WebSocket `ready` message. Additive fields do
not bump it; incompatible changes do.

## Authentication and visibility

Every route uses the normal Hans authentication: HTTP Basic or the signed
session cookie. There is no separate browser token, and no token is ever
accepted in a URL or query string. Browser routes are owner-only: a foreign or
invisible session answers `404`, a readable grantee/public session also answers
`404` (the visible browser is owner-exclusive). `plan` sessions answer `403`
for actions, control and sign-in.

Cross-origin pages need their exact origin in `web.corsOrigins`; no wildcard
is accepted. The authenticated browser cookie is `SameSite`-scoped by the
existing Hans rules.

## Attach, list, detach

```
POST /api/sessions/{session}/attachments
{"surface": "browser", "version": 1, "capabilities": {}, "role": "viewer"}
→ 200 {"attachmentID": "att_…", "seq": 1, "role": "viewer", "protocol": 1}
```

- `version` is 1..100; `capabilities` is a JSON object/array ≤ 4 KiB.
- `role` is `"controller"` (default) or `"viewer"`. One controller plus up to
  four viewers exist per `(owner, session, surface)`. A new controller
  replaces the old one (`attachment.replaced`); viewers never replace anyone
  and never receive commands. Limits: 4 viewers per key, 128 attachments per
  owner (`409`); there is no global cap between owners.

```
GET    /api/sessions/{session}/attachments
→ {"data": [{"surface": "browser", "id": "att_…", "role": "controller", "connected": true, "lastSeen": 173…}]}

GET    /api/sessions/{session}/attachments/{attachment}/command?timeoutMs=10000
→ 200 {"requestID": "atr_…", "tool": "…", "args": {…}}   or 204 on timeout
POST   /api/sessions/{session}/attachments/{attachment}/result
{"requestID": "atr_…", "ok": true, "result": {…}}
→ 200 {"accepted": true}
DELETE /api/sessions/{session}/attachments/{attachment}
→ 204
```

Commands are delivered at most once and never replayed. Arguments and results
stay in memory and never appear in events, audit rows or the database.

## Events (SSE)

```
GET /api/events        (text/event-stream; owner-scoped; `since`/Last-Event-ID`)
```

Envelope: `{"id": "evt_…", "seq": 1, "created": 173…, "type": "…", "data": {…}}`.

| Type | `data` |
| --- | --- |
| `browser.frame` | `sessionId, frameID, tabID, attachmentID, width, height, seq` |
| `browser.control` | `sessionId, control, status, attachmentId, leaseExpiresAt` |
| `attachment.attached` | `sessionId, attachmentId, surface, role, seq` |
| `attachment.replaced` | `sessionId, attachmentId, replacedAttachmentId, surface, role` |
| `attachment.detached` | `sessionId, attachmentId, surface, reason` |
| `attachment.control` | `sessionId, attachmentId, requestId, status` |

Events carry ids and metadata only: never frame bytes, page content, form
values, URLs or credentials. `browser.frame` `width`/`height` are the encoded
JPEG size or `null` when the server could not read the frame header - clients
must treat `null` as unknown, never as zero.

## Frames

```
GET /api/sessions/{session}/browser/frames/{frameID}
→ 200 image/jpeg (cache-control: no-store)
```

Owner-only; missing, expired, foreign, wrong-session and undecryptable frames
are one fixed `404`. Frames are capped (dimensions, bytes), scrubbed of form
values before capture, and retained briefly (TTL and per-session caps).

## Actions

```
POST /api/sessions/{session}/browser/actions
{"attachmentID": "att_…", "action": "click", "tabID": "…", "args": {"x": 10, "y": 20}}
→ 200 {"ok": true}
```

`action` is one of `click {x,y,button?}`, `hover {x,y}`, `fill {value}`,
`scroll {deltaX,deltaY}`, `press {key}`, `select {value}`, `focus {}`; args are
≤ 4 KiB and may never contain `url`, `evaluate`, `expression`, `script`, `cdp`,
`method` or `params`. Requires the controller attachment; while the owner
holds the control lease only that attachment is accepted (`409` otherwise).

## Control lease

```
GET   /api/sessions/{session}/browser/control
→ {"control": "agent"|"owner", "leaseExpiresAt": null|173…, "updatedAt": 173…}
PATCH /api/sessions/{session}/browser/control
{"control": "owner"}              take over
{"control": "agent", "release": true}   release
```

Owner-only, controller attachment required, `plan` is `403`. While `owner`
holds the lease, agent/subagent browser calls in every session of that owner
conflict. A disconnected or replaced attachment starts a 30 s grace.

## Live stream (WebSocket)

```
POST /api/sessions/{session}/browser/stream-ticket
{"attachmentID": "att_…"}
→ 200 {"ticket": "bst_…", "expiresAt": 173…, "attachmentID": "att_…"}
```

Tickets are single-use, bound to `(owner, session, attachment)` and expire
after 30 s. Then upgrade:

```
GET /api/sessions/{session}/browser/stream     (Upgrade: websocket)
```

The first text message is `{"ticket": "bst_…"}`. Send it only after the
`101 Switching Protocols` response (do not pipeline it with the upgrade
request). The server answers
`{"type": "ready", "protocol": 1, "attachmentID": "…", "role": "…", "control": "…"}`
and then pushes:

- text `{"type": "frame", "frameID": "…", "tabID": "…", "width": 800, "height": 600}`
  immediately followed by one binary message with the JPEG frame (same
  caps/scrub as the artifact store). `width`/`height` are the actual encoded
  JPEG dimensions (the captured viewport after caps, not the requested clip),
  so a client maps pointer positions to page coordinates; both are `null`
  when the server cannot read the JPEG frame header (never a guessed size).
- text `{"type": "control", "control": "agent"|"owner"}`;
- text `{"type": "pong"}` in reply to `{"type": "ping"}`;
- text `{"type": "action", "action": "…", "ok": true}` or
  `{"type": "error", "message": "…"}` (fixed messages, no page data).

Client text messages are `{"type": "ping"}`, `{"action": …, "tabID": …, "args": {…}}`
and `{"control": "agent"|"owner", "release": bool}`. Client frames must be
masked. Close codes: `4001` ticket missing/invalid/reused, `4002` attachment
unavailable, `1000` normal.

## Sign-in handoff

```
POST /api/sessions/{session}/browser/signin
{"attachmentID": "att_…", "tabID": "…", "username": "…", "password": "…", "submit": true}
→ 200 {"ok": true}   or 409
```

Owner-only, controller attachment plus the control lease, `plan` is `403`,
10 attempts per user per minute. The owner focuses the page field first; the
server then drives a fixed sequence (optional username + Tab, password,
optional Enter) through the same whitelisted actions. Values are kept in memory only: never in
messages, events, audit rows, logs, errors or the database. The owner form is
private UI, never a chat message.

## Errors

`401` unauthenticated · `403` `plan`/feature permission · `404` foreign,
invisible or expired id · `409` attachment/control conflict or limit ·
`413` oversized body · `429` rate limit with `Retry-After`.

## Reference client (browser JS)

```js
const session = "ses_…";
const attached = await fetch(`/api/sessions/${session}/attachments`, {
  method: "POST",
  credentials: "same-origin",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ surface: "browser", version: 1, capabilities: {}, role: "viewer" }),
}).then((response) => response.json());

const events = new EventSource("/api/events");
events.onmessage = (message) => {
  const event = JSON.parse(message.data);
  if (event.type !== "browser.frame" || event.data.sessionId !== session) return;
  frame.src = `/api/sessions/${session}/browser/frames/${event.data.frameID}`;
};
```

A controller client adds the attach `role: "controller"`, takes the lease with
`PATCH /browser/control`, and sends actions with its `attachmentID`, the
`tabID` from `browser.frame` and the whitelisted verb/args.

## External clients (example: OpenCode)

OpenCode hosts its own Chromium in the desktop app and tunnels control to the
server. Displaying the Hans browser elsewhere is the inverse: any third-party
client logs into Hans with Basic or a cookie, attaches as a viewer,
subscribes to the live stream, renders each JPEG frame in its pane and posts
whitelisted actions only after the user takes the control lease.

The bundled Hans web UI is the reference client
(`assets/ui.html`): it attaches as viewer or controller, shows the frames,
sends click/fill/Enter/scroll and toggles the control lease. Other clients,
including OpenCode or a script, use the same contract described here.
