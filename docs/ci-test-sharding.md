# Rust CI test sharding

The ordinary `ci / test` check remains the required result gate. Repository-owned
PRs and main pushes compile four time-balanced libtest shards independently on
Ubuntu 24.04 with Rust 1.100.1, the existing Cargo profile and
`cargo test --locked --all-targets --no-run --message-format=json`. This replaces
only the root serial Cargo test execution. Format, all-target Clippy and the
separate UI-block schema tests remain required through `test-checks`; the
TUI, tunnel, Rune clients, E2E, Ratchet, privileged and fixture workflows stay
unchanged. External fork PRs retain the original complete serial test path,
including lint and schema, without transferring artifacts.

Whole harnesses preserve default libtest process semantics and ignored helper
tests. Each shard discovers every Cargo-reported executable and the exact
`target/debug/hans` helper before assigning whole harnesses. It runs only its
time-weighted partition, requiring successful process exit and exact test
counts. Each report contains the full target/source/test/ignored inventory,
same source SHA/workspace/run/attempt/architecture/compiler/profile identity,
the historical timing fingerprint and the actual selected result counts.

The final `test` gate requires all expected jobs' success, rejects any
unexpected skip, requires all four unique reports, checks identical complete
inventories and identities, recalculates deterministic assignment, and verifies
every selected result and aggregate count. Missing, duplicate, malformed,
oversized or inconsistent reports fail closed. Only bounded JSON reports
(2 MiB maximum each) are transferred, never executables or target directories.
The four fresh builds deliberately do not share or concurrently write a Rust
cache; the preexisting lint/schema cache remains. Rerun **all** CI jobs for a
retry because report names and identities include the run attempt.

Timing estimates are the two historical libtest runtime samples (integer ms)
per repository-relative Cargo target source in
`scripts/ci-rust-shard-timings.json`. The timing key distinguishes
`src/lib.rs` and `src/main.rs`. For a new, renamed, ambiguous or changed-count
target, use the largest matched estimate; if nothing matches, fall back to
deterministic count balancing. Rounded zero values have a 100 ms floor.
Estimates affect only balancing, never test selection or coverage. Refresh
the timing file after substantial changes by recording exact source paths,
passed/ignored counts, two actual serial durations and run provenance.

Run the real local fixture with Rust 1.100.1:

```sh
python3 scripts/test-ci-rust-shards.py
```

It compiles a tiny Cargo crate four separate times, validates the real helper
and ignored behavior, compares with a complete successful serial Cargo
inventory, checks deterministic scheduling and rejects failing/invalid,
missing, duplicate, wrong-inventory and oversized reports.

For focused independent parity verification of future changes, run the ordinary
Cargo test command and then its same-scope no-run JSON form, write a baseline
inventory using `ci-rust-shards.py inventory`, and pass it to the aggregate
with `--baseline` (same checkout, profile and run identity). At introduction
the temporary combined-train CI runs this as a mandatory one-time reference;
remove that duplicate serial gate after exact parity is established and
rerun the final tree's CI. No permanent duplicate full serial baseline.

## Measurement (PR #213)

The experimental compile-once approach transported a 1.6 GB executable
archive. In the actual weighted run
[52816394718](https://github.com/all-the-rest/hans/actions/runs/52816394718),
four time-weighted shards took about 8m07s including build and transfer,
plus 33s aggregate, versus cold Cargo about 9m05s and warm about 7m30s.
That approach was not accepted.

The independent-build experiment
[52821246011](https://github.com/all-the-rest/hans/actions/runs/52821246011)
matched all 67 historical timings and every original test inventory
(1,268 passed, two ignored). Cold Cargo was 12m22.6s, warm 10m15.97s; the
ordinary test job took 12m20.79s. Four independently compiling weighted
runners completed from the first runner start to the last runner finish in
5m41.6s plus 12.66s aggregation (approximately 5m54s, 42% less than warm
Cargo). Runner time totaled about 17m57s plus 13s aggregation. Two runners
took about 9m20s plus aggregation and were not selected. These are one-run
measurements, not a guarantee of future speed; compare actual full CI on
the combined train and retain all security/test gates.
