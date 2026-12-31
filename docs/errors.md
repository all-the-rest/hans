# Error `_tag` taxonomy (#72)

Every JSON error response carries a stable `_tag` next to the HTTP
status. Clients must key on **status + `_tag`**, never on the
human-readable `message` text (wording may change; tags are the
contract). The generic status→tag mapping lives centrally in
`tag_for_status` (`src/http_io.rs`); the variants marked † are
context-specific tags assigned deliberately at their call sites
instead of the generic mapping for that status.

| `_tag` | HTTP status | Meaning | Keyable |
|---|---|---|---|
| `BadRequest` | 400 | Malformed/invalid request (also fallback for unmapped statuses) | yes |
| `UnauthorizedError` | 401 | Not authenticated (public sharing is not anonymous access) | yes |
| `ForbiddenError` | 403 | Authenticated but not allowed (role/permission/owner-write) | yes |
| `AutomationsDisabled` † | 403 | Feature gate: `automations.enabled` is off — distinct from an authz `403 ForbiddenError` | yes |
| `UserServersDisabled` † | 403 | Feature gate: `mcp.userServers.enabled` is off (every `/api/mcp/user-servers` route) — distinct from an authz `403 ForbiddenError` | yes |
| `NotFoundError` | 404 | Unknown id, or invisible foreign id (existence never leaks as 403) | yes |
| `MethodNotAllowed` | 405 | Route exists, method does not | yes |
| `Conflict` | 409 | State conflict (incl. paused session: `session is paused`) | yes |
| `SessionBusy` † | 409 | A turn already holds the session reservation (session endpoints) | yes |
| `ReceiptExpired` † | 409 | Durable text operationId is outside its retry window; do not silently create another operation | yes |
| `ReceiptConflict` † | 409 | Durable text operationId refers to a different submission; not retryable | yes |
| `SessionConflict` † | 409 | A session PATCH lost its compare-and-swap: the row changed since it was read (retry) | yes |
| `ApprovalRequired` † | 409 | MCP single-tool run needs approval first (`mode: "ask"`, carries `server`/`tool`/`mode`/`status`) | yes |
| `PayloadTooLarge` | 413 | Body/frame over cap | yes |
| `RateLimited` | 429 | Per-user/per-route limiter (`Retry-After` header set) | yes |
| `InternalError` | 500 | Server-side failure; message is fixed/generic where it could echo secrets | yes |
| `BadGateway` | 502 | Upstream MCP refresh unavailable | yes |
| `ServiceUnavailable` | 503 | Unmapped upstream unavailable (reserved) | yes |

Notes:

- `404` vs `403` follows the isolation contract: foreign ids answer
  `404`; a *visible* resource the caller may read but not write
  answers `403`.
- Success responses have no `_tag`. SSE/event payloads are not error
  responses and follow their own shapes (`docs/events.md`).
