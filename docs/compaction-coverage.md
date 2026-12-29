# Verified compaction checkpoints (#176)

This follow-up supersedes the older compaction-limit descriptions until they can
be synchronized.

- New checkpoints are marked `coverageVerified` only after all selected source
  fragments complete successfully. Original message rows are not rewritten.
- Each provider request contains at most 100,000 Unicode characters in its
  user message and 512 KiB serialized messages. The previous checkpoint is
  carried forward. Empty, non-text or over-16-KiB summaries fail without
  advancing the boundary.
- After the first verified checkpoint, compaction reads only newer uncovered
  rows. Legacy checkpoints have unverified coverage; create a fresh manual
  compaction with a new idempotency key to rebuild coverage from the original
  transcript before continuing. A repeated stored key still returns its record.
- Keep complete recent turns around `historyMessages`, subject to a 256 KiB
  serialized tail budget and a row reserve. If one recent turn is too large,
  compact that entire turn so the next ordinary request can run. No partial
  turn or partial source row is marked fully consumed.
- Subsequent turns include all provider-visible rows after the verified
  boundary within the explicit 512 KiB serialized history limit and the
  greater of 256 rows and configured `historyMessages`. Beyond either,
  require another compaction instead of silently omitting rows.
- If there are no additional eligible rows, a fresh compaction request returns
  nothing-to-compact; replaying a successfully stored key remains idempotent.
  A summary is lossy; it is not a guarantee of exact semantic recall.

The additive boolean `coverageVerified` appears in the compact response and
session context metadata. No changes are made to provider dispatch or approval.
