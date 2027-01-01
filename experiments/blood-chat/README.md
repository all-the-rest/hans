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
- Native CLI uses only a new in-memory synthetic fixture, prints a fixed
  JSON example and accepts no arguments. File-persistence tests use only
  new temporary database files with the experiment's distinct fixture tables.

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
```

The sample prints the latest complete fixed synthetic pair and a cursor
for the older pair. No network is needed for use. The workspace is not
included in the existing Rust build or release.

## Observed verification (Linux x86_64)

Blood 0.0.30 frozen check and lint succeeded (zero lint findings); all
four native tests passed. The native CLI built to 5,044,632 bytes and
returned the expected latest pair (IDs 3 and 4, cursor "3"); supplying
an extra argument returned exit status 2. This is not a size comparison
with production Hans, since the implemented scope is much smaller.
