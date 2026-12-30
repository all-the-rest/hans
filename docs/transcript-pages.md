# Bounded transcript reads

Authenticated clients may request GET /api/sessions/:id/messages. Detect support with
`transcriptPagination: true` in GET /api/health. The existing session-detail endpoint is unchanged.
Optional `limit` counts complete user turns (default 50, range 1–100); initial non-user rows form
one group. The first page contains the newest turns. Messages within each response are ordered by
increasing database ID, using the existing transcript schema and share projections. Treat
`nextBefore` as an opaque string. To prepend older history, repeat with `before=<nextBefore>`;
null means history is exhausted. New appends do not move a previous boundary. IDs from another
session and invalid/non-user cursors give 400; inaccessible sessions give 404 and anonymous
requests 401. Changes to access take effect on the next request.

At most 1024 visible rows, 4 MiB of stored fields and 2 MiB of serialized JSON per page. Short pages
with a non-null cursor are not EOF. A turn that cannot fit alone returns 413 (PayloadTooLarge);
never skip it silently or fall back to loading a whole transcript.
