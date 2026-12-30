# Progressive transcript loading in the embedded web UI

The authenticated default `/` UI negotiates the server's
`transcriptPagination` and `sessionMetadata` capabilities from
`/api/health`. When both are available, opening a session fetches
`/api/sessions/:id/metadata` and the newest
`/api/sessions/:id/messages?limit=20` complete-turn page in parallel.
The metadata route uses the same readable-session authorization, owner-only
plugin fields and shared goal behavior as ordinary session detail, without
reading or serializing message rows. The legacy detail GET remains unchanged.

Use **Load older messages** to request the server's opaque string cursor.
A short page with a non-null cursor is not end-of-history. Prepending keeps
the current viewport anchor and already loaded/live UI nodes (including
tool-result pairs and document revisions), rather than replaying all history.
Initial or older page errors are explicit and retryable; a 413 cannot be
silently skipped or converted into a full-detail fetch. A revoked/inaccessible
session is cleared when an access failure is observed. An older server that
explicitly lacks the capabilities still uses its legacy detail endpoint and
warns if the legacy 1,000-row cap is reached. A transport/capability error is
not permission to fall back. This is progressively loaded history, not
unbounded automatic prefetch or DOM virtualization.

Session switches cancel outstanding history requests and fence late responses;
live streams and their metadata refreshes are scoped to the current session
generation and active stream generation, so a preceding stream’s late EOF cannot
unlock a newer turn in the same session. A completed turn refreshes lightweight metadata, not discarded
full transcript rows, on a capable server. Readers scrolled into older
history stay there as live messages arrive; explicit submissions follow
the newest edge.

HTTPS applet cards initially reserve the intended frame size with a Load app
button. The iframe is created only when the placeholder intersects the
transcript viewport or the user explicitly activates it; unsupported
IntersectionObserver means explicit activation only. Sandbox/referrer/allow
attributes and frame source validation remain unchanged. The ten-second
fallback clock starts at activation, and session teardown cancels observers,
timers and stale frame identity.

## Local synthetic measurement (#215)

Three alternated Chromium 158 runs used the embedded HTML from parent
tree `0d6c25aa` and the final independently reviewed candidate UI blob
`309e7b49`, with the same synthetic 500-turn/1,000-row history and an HTTPS applet
inside the newest page but initially offscreen. With synthetic local API routes:

| Initial snapshot | Before | After |
|---|---:|---:|
| History response body bytes | 841,718 | 33,154 (metadata + newest page) |
| Initial message/widget DOM children | 1,000 | 40 |
| Offscreen applet requests | 1 | 0 |
| Median navigation to newest rendered row | 8.259 s | 0.348 s |

The roughly 96% payload and DOM reductions are deterministic for this fixture;
wall times are indicative local measurements, not guaranteed production
latency. The extra initial health check is small. Embedded HTML grew from
97,643 to 112,124 raw bytes (gzip 23,174 to 26,559), far smaller than the
history avoided; no JS bundling/splitting is introduced.

The optional Rune WebGPU client is unchanged: it is not the default embedded
web UI and needs separate delivery/WASM measurements before any split or
pagination migration.
