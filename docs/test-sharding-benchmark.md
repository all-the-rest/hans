# Rust test sharding experiment (Refs #203)

This **additional benchmark** does not change the required CI jobs, release,
privileged UID/Landlock/workspace isolation or the pinned fixture workflow.
The current workflow compares the existing root `cargo test --locked --all-targets`
on a clean runner against time-weighted whole-libtest-binary partitions (2/4
runners each compiling independently). The earlier compile-once experiment
(1, 2, 4 runners sharing one compile) and its measured results are preserved below. The existing command excludes doctests; separate UI-schema and Rune
desktop commands continue including them, unchanged. TUI/tunnel, fmt, Clippy,
and browser Playwright remain unchanged. No production/provider data.

Why whole harnesses? They preserve Rust libtest's default intra-binary
concurrency and process semantics; e.g., the ignored child-process fixture in
`browser_reap` and the explicitly ignored live LLM fixture test remain intact.
This is the equivalent Cargo-metadata alternative in #203, **not nextest**.
Count mode preserves the original deterministic test-count allocation; time
mode experimentally balances measured per-harness duration using longest-
processing-time first. Both retain whole libtest processes. A single dominant
harness may still justify a separate per-test nextest compatibility review. Playwright's prior
15–16 tests took about 40–43 seconds on two workers; first target Rust's
roughly nine-minute execution, not extra browser runner/setup overhead.

## Current independent-build benchmark

The previous compile-once method paid a 1.6 GB archive transfer and packing
cost despite short cold compilation. The current workflow replaces those
artifact jobs with six parallel, independently compiling runners (time-weighted
2 and 4). Each uses exactly `cargo +1.100.1 test --locked --all-targets --no-run
--message-format=json` on the same runner image and source, then discovers
and runs only its assigned whole libtest binaries from its local build. The
ordinary cold/warm Cargo baseline runs in parallel. No executable, Cargo
cache, or target directory is transferred. Only bounded JSON inventory and
report files (maximum 2 MiB each) are uploaded; no extra required CI gates.

Every runner discovers the *full* target inventory and checks original test
binary and helper paths before selection. Its report binds a canonical hash
of all binary paths, repository-relative source paths, test names and ignored
names, helper path, timing configuration, exact source/workspace/profile/ABI/
compiler and run/attempt identity. Independently compiled binary contents need
not be byte-identical across runners and are not compared. The final job
compares the inventory fingerprint with the successful ordinary Cargo baseline,
recomputes time-based assignment, verifies each report's exact membership,
and requires every 2/4 shard report. A failed, cancelled, skipped, missing,
duplicate, wrong-inventory or wrong-timing report fails the benchmark. No
archive transfer means a fresh compile per runner, retaining the normal test
command's precise target scope and libtest execution behavior.

For each candidate compare the *largest* elapsed job path from first runnable
job start through the final selected runner finish plus validation overhead;
include actual toolchain setup, compilation, inventory discovery, execution,
small artifact upload and queue delays. The benchmark aggregate waits on the
comparative baseline by design; do not treat that artificially long full run
as the prospective production critical path. Sum actual runner durations for
that configuration plus validation cost. Compare against both cold and warm
Cargo and existing CI costs. If there is no clear meaningful benefit, do not
adopt sharding. Existing required CI remains unchanged regardless of the
experimental outcome.

## Historical compile-once benchmark and decision

Open the draft on a repository-owned branch (the workflow triggers only when
these benchmark files change). Wait for its regular CI gates and benchmark
aggregate. The benchmark is intentionally not a new required branch-protection
check before evaluation. The optional manual dispatch works after this
workflow exists on the default branch. For retries, rerun **all** jobs, not
just failed jobs (run-attempt-keyed artifacts).

The root Cargo baseline and build use the same SHA, Ubuntu 24.04 x86-64,
Rust 1.100.1, checked-in build flags and locked dependencies. Compare cold
baseline wall time, its second warm full Cargo run and warm `--no-run` compilation, archive
build time, archive size / upload/download times from job logs, extraction
and each shard's execution duration. Measure critical path as compile +
upload + slowest selected shard's queue/setup/download/extraction/execution.
Add the runner durations (including separate baseline/benchmark overhead
only when reporting total experimental cost); compare count mode (1/2/4) and time mode (2/4) without conflating the extra
simultaneous benchmark variants. One shard has no balancing choice, so its
single count-mode run is the common reference.
Repeat a fresh run for variance. Compare a realistic warm compile estimate from the immediate no-run build
against the same archive transfer/shard cost. A persistent cross-run dependency
cache is deliberately not introduced; the measured warm full Cargo baseline
and no-run compile are same-run warm, not claims about production cache hits.
The aggregate reports the slowest ten binaries and maximum/sum extraction
plus test times by configuration; a dominating harness is an explicit reason
not to adopt binary-level sharding.
Initial real benchmark (PR #213, head `ef321c3`, run `52786031544`):
the existing profile's Cargo baseline passed both runs (1,268 passed, two
ignored each). Cold full test: 11m 52.251s; warm full test: 10m 1.405s;
warm no-run: 0.149s. The separate compile job took 1m 28.176s cold and
0.209s warm, but the original 2 GiB raw archive limit rejected the bundle
before compression. A second run (`52792341452`) measured an actual
6,975,740,576 raw bytes (68 executables; largest 128,700,944 bytes) after
1m 50.532s cold and 0.180s warm compile. Its 6 GiB raw limit also
rejected the bundle. A third run (head `fa0536a`, compile job
`163418495662`) measured the same raw size with 82,408,923,136 bytes
available and a 1m 27.310s cold compile. Its experimental debug-only
transport stripping failed strict ELF runtime-equivalence verification.
None of these runs measured a shard speedup.

The benchmark returns to byte-for-byte copies of the original Cargo test
executables and helper, with no stripping or changed compile profile. The
finite 8 GiB raw limit budgets the measured 6.50 GiB with about 23% headroom;
the 3 GiB compressed and 512 MiB member limits remain. Packing reserves
worst-case disk space per member, and restoration requires full raw size
plus 256 MiB headroom. Actual executable count, raw/compressed bytes and
largest members are reported. This is measured sizing, not a claim that
compression or sharding will be faster. If the compressed cap or transfer
cost remains excessive, consider partition-specific archives in a separate
experiment rather than raising the cap again or dropping tests.

Fourth run (`52803221128`, exact draft head `d84f86d`) completed all
benchmark jobs and covered the same 1,268 passing and two ignored tests in
all modes. Cold Cargo command 11m54.203s; warm Cargo command 10m7.838s;
cold compile-only 1m22.598s; 1,601,153,555-byte ZIP took 71.332s to pack.
From the compile job's first log to the last selected shard's final log
(including transfer/setup), count mode took 13m31s (1 shard), 13m46s (2), and
10m07s (4). Compile plus constituent runner durations were approximately
13m25s, 15m32s, and 23m03s, excluding final aggregation. These are one-run
measurements, not a production recommendation.

## Duration-based comparison

`scripts/ci-rust-shard-timings.json` contains all 67 harness timings from
[the successful baseline job](https://github.com/all-the-rest/hans/actions/runs/52803221128/job/163445801173).
Each has both cold/warm libtest `finished in` samples (integer ms), with
passed/ignored counts. The source path is relative to the repository (Cargo
`target.src_path`); `src/lib.rs` and `src/main.rs` remain distinct. A later
hash change does not invalidate the logical source key. The historical mean
is a scheduling estimate, not guaranteed runtime. Rounded zero values have a
100ms minimum; a new/changed-count/ambiguous source uses the largest matched
weight as a conservative fallback. If no source matches, time mode uses
original deterministic count balancing. Results explicitly report match count,
provenance and estimated partition load; refresh the checked-in measurements
from a successful baseline when test execution changes significantly. The
fresh baseline continues independently and does not delay sharding.

In the earlier compile-once experiment the compile job validates and includes
the bounded historical timing config in its same-run SHA-verified bundle. Both execution and aggregate membership
checks use that exact config, and compare the Cargo source path alongside the
exact test names/ignored names. Count and time modes have distinct mandatory
reports; failing, missing, duplicate or wrong-membership reports reject the
benchmark. That workflow retained one compile job and tested count 1/2/4 and
time 2/4 against the same executable archive and cold/warm baseline; no new
required gate. The weighted run (`52816394718`, head `faf99a8`) completed
all checks and exact 1,268 passing / two ignored inventories. Cold Cargo
command was about 9m05s; warm was about 7m30s. Compile-to-last-shard critical
path was about 9m28s (two weighted shards) and 8m07s (four weighted shards),
plus about 33s aggregate. Thus transferring the full archive did not justify
adopting the method. The current independent-build experiment avoids it. The estimated load is not an observed speedup; compare actual
critical path and runner usage as above before changing default CI.

Do not recommend a new production default until real same-SHA measurements,
full coverage and cost tradeoff are reviewed.

The historical archive implementation contains only Cargo-reported regular executable test harnesses
and the matching `target/debug/hans`. The build records source SHA, run and
attempt, absolute workspace (compile-time Cargo paths are embedded),
architecture, OS, glibc and exact compiler version. Same-run, checksum-verified
artifacts must restore to the same paths in a fresh checkout; member paths,
sizes, checksums and dependency linkage are validated. Missing helper, custom
harness, benchmark, unexpected dynamic target dependency, mismatched discovery,
failed/cancelled/missing/duplicate shard or differing inventory fail closed.
Non-owner fork PRs cannot transfer benchmark artifacts. Artifact retention is
two days and actions are SHA-pinned. No elevated test execution.

In both historical and current modes each harness runs once per configuration with unchanged default libtest
arguments, reporting successful, failed, ignored, measured and filtered counts.
The aggregate compares exact test and ignored names against the Cargo
baseline inventory and verifies every required shard report. A tiny real
Cargo fixture verifies byte-identical archive members, successful sharding,
helper path, ignored fixture
behavior, deliberately failing test (must fail), missing report (must fail) and
tampered archive member (must fail). The same fixture now also freshly
compiles each independent partition, verifies the complete baseline fingerprint,
and rejects missing/duplicate/invalid reports, timing or inventory mismatches,
and failing tests without emitting a successful report. To run locally:
`python3 scripts/test-ci-rust-shards.py` with Rust 1.100.1 installed.

No performance result for independent-build sharding is asserted until GitHub executes the benchmark.
