# Compile-once test sharding experiment (Refs #203)

This **additional benchmark** does not change the required CI jobs, release,
privileged UID/Landlock/workspace isolation or the pinned fixture workflow.
It compares the existing root `cargo test --locked --all-targets` on a clean
runner against whole-libtest-binary partitions (1, 2, 4 runners sharing one
compile). The existing command excludes doctests; separate UI-schema and Rune
desktop commands continue including them, unchanged. TUI/tunnel, fmt, Clippy,
and browser Playwright remain unchanged. No production/provider data.

Why whole harnesses? They preserve Rust libtest's default intra-binary
concurrency and process semantics; e.g., the ignored child-process fixture in
`browser_reap` and the explicitly ignored live LLM fixture test remain intact.
This is the equivalent Cargo-metadata alternative in #203, **not nextest**.
Shards balance the number of discovered non-ignored tests; a heavy unit binary
may dominate runtime, so use measured durations to decide whether per-test
nextest is worth a later, separate compatibility review. Playwright's prior
15–16 tests took about 40–43 seconds on two workers; first target Rust's
roughly nine-minute execution, not extra browser runner/setup overhead.

## Benchmark and decision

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
only when reporting total experimental cost); compare 1, 2 and 4 runner
configurations without conflating the extra simultaneous benchmark variants.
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

Do not recommend a new production default until real same-SHA measurements,
full coverage and cost tradeoff are reviewed.

The archive contains only Cargo-reported regular executable test harnesses
and the matching `target/debug/hans`. The build records source SHA, run and
attempt, absolute workspace (compile-time Cargo paths are embedded),
architecture, OS, glibc and exact compiler version. Same-run, checksum-verified
artifacts must restore to the same paths in a fresh checkout; member paths,
sizes, checksums and dependency linkage are validated. Missing helper, custom
harness, benchmark, unexpected dynamic target dependency, mismatched discovery,
failed/cancelled/missing/duplicate shard or differing inventory fail closed.
Non-owner fork PRs cannot transfer benchmark artifacts. Artifact retention is
two days and actions are SHA-pinned. No elevated test execution.

Each harness is run once per configuration with unchanged default libtest
arguments, reporting successful, failed, ignored, measured and filtered counts.
The aggregate compares exact test and ignored names against the Cargo
baseline inventory and verifies every required shard report. A tiny real
Cargo fixture verifies byte-identical archive members, successful sharding,
helper path, ignored fixture
behavior, deliberately failing test (must fail), missing report (must fail) and
tampered archive member (must fail). To run that locally:
`python3 scripts/test-ci-rust-shards.py` with Rust 1.100.1 installed.

No performance result is asserted until GitHub executes the benchmark.
