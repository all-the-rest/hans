# Durable plain-text submission (#223)

This is the explicit durable-text backend mode for an already authenticated
owned session. It does not replace the ordinary online streaming message
contract or the existing busy prompt queue. It does not enable offline
inference, background agents, attachments or additional permissions.
Without a `delivery` field the existing online stream is unchanged.
An explicit unsupported delivery selector is rejected, not silently streamed.
Clients may discover it through `GET /api/health` (`durableTextSubmission`).

Send a plain-text message with the ordinary messages POST and:

```json
{
  "delivery": "durable",
  "operationId": "run-<timestamp-ms>-<unique-client-nonce>",
  "content": "A message explicitly submitted by the user"
}
```

The optional existing model override is supported. Do not combine this
mode with queued delivery, additional action markers or attachments.
Retain the same operation ID, text and optional model for a retry.
A new operation ID must never be minted as an automatic response to an
ambiguous attempt. The timestamp-bounded receipt window is 12 hours;
a small future clock allowance of 5 minutes accommodates clock skew.

When idle and allowed, Hans commits the user message and the operation
receipt, acknowledges with HTTP 202 and continues the explicitly accepted
ordinary turn. Disconnecting the acknowledgement socket does not cancel
that accepted turn; the normal explicit interrupt endpoint remains available.
A new submission to a busy or paused session is not accepted. The client
retains such a message locally and can retry the same operation when
appropriate. The ordinary queue mode remains separate.

The response carries `delivery`, `operationId`, receipt `id`, numeric
`messageId`, and `status`:
- `started-or-unknown` (202): the durable start exists. It may still be
  running or the outcome may be unknown after interruption or process loss.
  It is never automatically executed again.
- `completed`, `interrupted`, `failed` (200): a retained terminal receipt
  of the same accepted operation. After-turn hooks finish before the
  receipt is marked terminal.

A repeated request with the same operation returns the retained receipt
rather than initiating a second turn. Repeated requests count against the
same message rate limit. An existing receipt is read-only and can be
reconciled even if the session has subsequently been paused. No new
operation is accepted if current session/model/pause/rate conditions
refuse it. An expired or conflicting ID returns a fixed 409
(`ReceiptExpired` or `ReceiptConflict`), not a new turn; the client should
show the result and not silently replay it with another ID.

For clients that only need to reconcile status without making another
submission, `POST /api/sessions/:id/messages/receipt` accepts the same
durable text body, including the original operation ID, content and optional
model. It is an owner-only observation; the method is POST to keep the
text fingerprint out of URLs. It uses the same message rate bucket and
never reserves or starts a turn, persists a receipt, changes the session
or invokes a model/tool. Found receipts return the same acknowledgement
and HTTP status as above. A valid operation with no retained receipt
returns HTTP 200 with `delivery: "durable"`, the `operationId` and
`status: "not-observed"` (no message or receipt ID). This is only
point-in-time absence, not permission to automatically replay an ambiguous
submission. Expired and conflicting IDs keep their existing 409 tags.
Clients discover this capability through `GET /api/health`
(`durableTextReceiptObservation`).

The guarantee is one persisted user message and at most one initiation
for the retained operation, not exactly-once external effects. A process
loss after acceptance can leave an unknown outcome. Reconcile transcript
and receipt, and leave the decision to retry the task to the user.
Durable mode is receipt and snapshot oriented: global run/message events
and bounded history remain available, but this request does not stream
token deltas. Ordinary online SSE retains its existing behavior.

## Embedded Web GUI: minimal offline text

In the embedded Web GUI, submitting ordinary text while offline retains
one pending message in the current browser tab. It is not a general draft
or transcript cache. The pending copy is limited to 128 KiB of text and
has no local age-based expiry. If tab storage cannot retain the message,
the composer keeps the text and shows an error. The copy is tied to the
current account and chat; an unavailable or different chat does not
receive or display its text. Same-tab reload recovery is supported, not
retention after closing the tab or a shared outbox across tabs or devices.

A newly submitted, never-attempted message may make one automatic attempt
on the first observed reconnect, only in the foreground while its
original chat is still open, idle and eligible. If that reconnect occurs while hidden, busy or in a
different chat, the automatic opportunity is consumed and the item remains
manual. Reload/startup never arms automatic sending again. Untouched text
in the composer is never sent automatically. An ambiguous request, refusal
(including busy or paused), or accepted-but-unknown receipt never arms
another automatic attempt. The client nonce is assigned when the message
is queued; immediately before its first actual POST, the GUI binds that
nonce to a current wire timestamp and persists the resulting operation ID.
A previously attempted ID is never restamped. This lets a never-sent
message remain pending while offline without using an already stale
operation ID when it first reaches the server. Use the visible manual
retry/check-receipt action in the original chat to reconcile the same
attempted operation ID. The server's existing 12-hour retry window and
receipt retention remain unchanged. If it reports expiry or conflict,
the local text remains visible and the retry action is disabled. Review
the transcript before the user deliberately discards the copy or starts a
new message; nothing is automatically replayed with a new ID. Discarding
the local copy does not cancel an already accepted turn; use the ordinary
explicit interrupt to cancel one.

Multiple online clients can independently reconnect and reconcile Hans's
server-side events and bounded transcript snapshots. The operation receipt
prevents another initiation of the same retained operation; this is separate
from the tab-local pending copy, which other clients do not share. The
ordinary foreground SSE reconnect and snapshot fallback remain the basis
for live reconciliation, including missed events and navigation.

Service-worker coordination was evaluated for this minimal flow. A worker
is not required or relied on: the foreground application performs the short
reconnect attempt and snapshot reconciliation even when no worker is
running. No background send, general API/content cache, or offline inference
is included. A future optional worker must not replace the foreground
fallback or initiate uncertain operations again.
