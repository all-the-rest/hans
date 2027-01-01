# Retained files and explicit image input (#208 / #209)

This describes the server API in the v0.20.0 feature candidate, not an already
released client feature. Use the existing authenticated session API; retained
files belong to the owning session. The embedded web UI and other clients do
not gain an upload picker just by implementing this server contract.

## Retain an original

All paths below are relative to `/api/sessions/:session/assets`. Retaining a
file does not send its contents to a model or copy it into the workspace. The
retained original is byte-exact and immutable. Storage must be available with
existing encryption; an unavailable store returns an error, not a successful
upload.

1. `POST /uploads` with JSON `operationRef`, `issuedAt`, `displayName` and
   `byteLength`. Choose a fresh 32-character lowercase hexadecimal operation
   reference and a current Unix timestamp in milliseconds for each deliberate
   upload. Keep both values and the exact chosen file for subsequent retries.
   The reply contains `id` (upload receipt) and `expiresAt` (milliseconds).
2. `POST /uploads/:receipt/content` with `application/octet-stream`, the
   exact declared content length and original bytes. Do not send multipart,
   JSON, compressed content or a different file on retry.
3. The reply is an original summary: `id`, `displayName`, `sha256` and
   `byteLength`. The original ID and upload receipt are different references.
   Check the returned byte count and hash if verifying a transfer.

Other operations (use `application/json` for begin, cancel, remove and
materialize, including empty requests):

| Method and suffix | Result |
| --- | --- |
| `GET /uploads` | `data`: current pending receipts with expiry, operation reference, name and byte count |
| `DELETE /uploads/:receipt` | `cancelled`: whether a pending upload was cancelled |
| `GET` | `data`: retained original summaries |
| `GET /:original` | Original summary |
| `GET /:original/content` | Exact original bytes as a binary attachment |
| `POST /:original/materialize` (empty body or `{}`) | `relativeReference` for an explicit workspace copy |
| `DELETE /:original` (empty body or `{}`) | `removed: true` when removed |

Names are descriptive labels, not paths or media types. Use a nonempty plain
name of at most 200 UTF-8 bytes. Do not assume a filename extension identifies
an image.

### Retry, limits and deletion

Repeat the same begin intent (including its original timestamp and operation
reference) after a lost response. Retry the same receipt using the original
bytes; conflicting intent or content is an error. Pending receipts expire after
15 minutes of inactivity, with a one-hour absolute lifetime. Completed receipts
are retained for 24 hours; receipt expiry does not remove a retained original.
After expiration or cancellation, use a fresh intent only for a deliberate new
upload. List the catalog before retrying an uncertain completed operation.

A single original can be up to 16 MiB. The logical catalog limits are 32 files
and 64 MiB per session, 128 files and 128 MiB per owner, subject also to instance
capacity. At most two pending uploads are allowed per owner. Temporary busy
responses (`429`) may be retried explicitly; capacity (`413`), conflict (`409`)
and missing/not retained (`404`) are distinct ordinary outcomes. These logical
limits are not promises about disk space, backup sizes or physical erasure.

Upload receipts have separate capacity accounting. A deleted completed original
no longer occupies one of the 64 session receipt slots, but its detached receipt
still counts toward the unchanged 256 receipts per owner and 1024 per instance
while retained. Pending and cancelled receipts still count toward the session
limit. Deletion does not change receipt replay protection or the existing
cleanup deadlines. A deliberate new upload uses a new operation reference; a
retry of the deleted operation does not restore its original.

Materialization is explicit. Use the returned relative file reference rather
than inventing a destination. An unchanged copy can be requested again; an
edited or conflicting copy is not overwritten. If the result is uncertain,
reconcile by explicitly retrying the same operation. The workspace copy behaves
like an ordinary file and is separate from the retained original. Removing the
original does not recall copies, downloaded files, or backups. Archiving a chat
is not deleting its files. Normal session deletion removes its retained catalog
and receipts; the existing owner-removal lifecycle also includes catalog cleanup.
Do not treat this as guaranteed physical erasure or as a guarantee about all
concurrent account-removal work. A fork does not import retained originals:
copied transcript references are historical records, not available assets in
that new session.

## File-only or explicit image analysis

For an ordinary immediate `POST /api/sessions/:session/messages`, optionally
include an `assets` array with original IDs and a mode:

```json
{
  "content": "Describe the selected picture.",
  "assets": [{"id": "<retained-original-id>", "mode": "vision"}]
}
```

`mode` defaults to `file`. File-only selections preserve descriptive transcript
metadata, but do not add original bytes to the model request or automatically
materialize a workspace file. To work with the file itself, first explicitly
materialize it and use the returned relative reference in the message.

`vision` is an explicit selection on that turn. It requires a model that
supports image input and a supported provider format (OpenAI chat or Anthropic
messages). Only a normalized PNG/JPEG rendition is sent to the model, not the
retained original. Retained originals and their hashes remain unchanged.
Image references are not automatically projected into future messages,
compaction or ordinary history requests. Descriptive transcript metadata is
retained; image bytes are not embedded into the transcript. Providers can
process the selected rendition according to their normal terms.

A message may select at most 16 distinct file references, including at most
four explicit vision selections. Each vision source must fit the 12 MiB limit
(24 MiB across selected originals) and image dimension and normalization budgets (normalized output at most
1024 pixels on its longest edge, 2 MiB per image and 4 MiB total; at most 5 MiB encoded image
data and 8 MiB for the full selected-image request). A model or
format change, unsupported image, missing asset, or exceeded budget fails the
selection rather than silently sending original bytes. Nonempty asset selections are not supported with queued delivery; durable
text delivery requires omitting the `assets` field entirely. For selected
files, use an immediate message. Text-only requests remain unchanged when `assets` is omitted.

## Verification status before release

Synthetic native HTTP upload/retry, catalog, removal and selected-image turn
checks passed in the candidate. A supported Linux confinement environment is
still required to verify the actual materialization path; the current local
runner could not create that sandbox. Full release and isolation gates,
physical capacity and concurrent owner-removal acceptance remain required.
No automatic rollout or real provider use is implied by these tests.
