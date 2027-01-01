# Experimental Hans chat core in Blood

This additive, pure Blood workspace is an isolated feasibility experiment,
based on the prepared Hans daily train at
`7a016d7fbd434c1cbb1fe32e9c38025105511dfe` (tree
`f2a76bd9804029a90d4174098c29d1b68da7b9c0`), as if its ordinary changes
were merged. No change to Hans Main, release, actual agent runtime or
permission boundaries is implied. The Rust production application remains
unchanged.

## Implemented scope

- Deterministic synthetic user/assistant pairs with a local SQLite fixture.
- Stable synthetic client message identity scoped by fixture session; exact
  identical repeats return the original pair instead of duplicating rows.
- User and assistant rows are written in one transaction. Failure rolls back
  the pair. Same test identity with different content is refused.
- Complete-turn keyset pages, chronological rows, user-message cursor in
  the same fixture session, nextBefore string, bounded 1–100 turn limit.
- Local session metadata: stable IDs, title/rename, activity time, archive
  display, and bounded session-list keyset pages ordered by recent activity
  and ID. Archive is only a display flag, not an execution or access policy;
  a cursor is a boundary, not a frozen snapshot across later edits.
- Local single-session chat search: case-insensitive Unicode text, line
  snippets capped at 200 characters, stable message references, bounded
  recent 500-message scan and explicit truncation. No workspace/file search
  or cross-session lookup implied.
- Native CLI uses only a new in-memory synthetic fixture and prints fixed
  JSON examples. It accepts no arguments or one of `--sessions` and
  `--search` or `--export`. The latter returns the complete, bounded snapshot
  of a fixed synthetic session and its messages in JSON; no file is written.
  File-persistence tests use only new temporary databases with the
  experiment's distinct fixture tables.

This borrows the ordinary pagination shape from the prepared Hans
`src/db_transcript_page.rs` contract. It is not the actual Hans encrypted
user database and cannot open it; no user account, existing transcript,
agent, tool, process, real model, authentication, permission or network
operation is part of this fixture. Psychoscript and the security/runtime
implementation are intentionally out of scope. The goal is to establish
which pure Blood domain pieces are practical, not to advertise a drop-in
agent engine.

## Build

Official pinned Blood 0.0.30:
https://github.com/anomalyco/blood/releases/tag/v0.0.30

Use the verified platform archive and locked official dependencies
(`sql`, `sql.sqlite`, `bsqlite`) before running:

```sh
blood pkg fetch
blood --frozen check
blood --frozen lint
blood --frozen test --engine native
mkdir -p target
blood --frozen build hans_blood_fixture.main -o target/hans-blood-fixture
./target/hans-blood-fixture
./target/hans-blood-fixture --sessions
./target/hans-blood-fixture --search
./target/hans-blood-fixture --export
```

The sample prints the latest complete fixed synthetic pair and a cursor
for the older pair. The session switch prints fixed local metadata after a
rename and archive display change. The search switch prints fixed synthetic
chat hits with stable message IDs. The export switch prints the synthetic
metadata and all message pairs from one database snapshot. No network is needed for use. The workspace is not
included in the existing Rust build or release.

## Observed verification (Linux x86_64)

Blood 0.0.30 frozen check and lint succeeded (zero lint findings); all
twelve native tests passed, including complete synthetic export. The earlier
search baseline CLI built to 5,101,976 bytes.
The default output was byte-identical to the previous native fixture
(IDs 3 and 4, cursor "3"); the session mode reported the expected rename,
ordering and archive flag; the previous session-mode output was also
byte-identical. The search mode returned two expected hits. An unsupported
argument returned exit status 2. This is not a size comparison
with production Hans, since the implemented scope is much smaller.
