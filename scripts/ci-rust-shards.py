#!/usr/bin/env python3
"""Fail-closed whole-libtest CI sharding with independent clean builds."""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import time

ROOT = Path.cwd().resolve()
TARGET = ROOT / "target/debug"
SUMMARY = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out")
ROW = re.compile(r"(.+): (test|benchmark)$")
PATH = re.compile(r"target/debug/(?:hans|deps/[A-Za-z0-9_.-]+|build/hans/[0-9a-f]{16}/out/[A-Za-z0-9_.-]+)$")
SHA = re.compile(r"[a-f0-9]{40}$")
TIMINGS_FILE = Path(__file__).with_name("ci-rust-shard-timings.json")
MAX_TIMINGS_BYTES = 256 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024
MIN_WEIGHT_MS = 100
SHARD_COUNT = 4
HELPER = "target/debug/hans"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)


def identity():
    sha = command("git", "rev-parse", "HEAD").strip()
    check(SHA.fullmatch(sha), "invalid source SHA")
    return dict(sha=sha, workspace=str(ROOT), architecture=platform.machine(),
                system=platform.system(), glibc=command("getconf", "GNU_LIBC_VERSION").strip(),
                rustc=command("rustc", "+1.100.1", "--version", "--verbose").strip(),
                profile_overrides={name: os.getenv(name) for name in (
                    "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG",
                    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")},
                run_id=os.getenv("GITHUB_RUN_ID", "local"),
                run_attempt=os.getenv("GITHUB_RUN_ATTEMPT", "local"))


def binary_path(raw):
    path = Path(raw)
    check(path.is_absolute() and path.is_file() and not path.is_symlink(),
          "Cargo executable missing or not a regular file")
    rel = str(path.relative_to(ROOT))
    check(PATH.fullmatch(rel) and path.resolve() == path, f"unexpected artifact path: {rel}")
    check(os.access(path, os.X_OK), "artifact is not executable")
    return rel


def test_env():
    # Cargo prepends these paths for dynamic loader and helper discovery.
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = os.pathsep.join(str(p) for p in (TARGET / "deps", TARGET))
    return env


def inventory(path, ignored=False):
    args = [str(ROOT / path), "--list", "--format", "terse"]
    if ignored:
        args.append("--ignored")
    text = command(*args, env=test_env())
    values = []
    for line in text.splitlines():
        if not line.strip():
            continue
        row = ROW.fullmatch(line)
        check(row is not None, f"non-libtest harness output: {line!r}")
        check(row[2] == "test", "custom benchmark harness requires explicit treatment")
        values.append(row[1])
    check(len(set(values)) == len(values), "duplicate test names")
    return sorted(values)


def source_key(row):
    # Cargo's source path is stable across compiler-artifact hash changes.
    # In particular src/lib.rs and src/main.rs must not share a Hans weight.
    path = Path(row["target"]["src_path"])
    check(path.is_absolute() and path.is_file(), "Cargo target source is missing")
    key = path.relative_to(ROOT).as_posix()
    check(valid_source(key), "invalid repository-relative target source")
    return key


def valid_source(key):
    return (isinstance(key, str) and 0 < len(key) <= 1024 and
            re.fullmatch(r"[A-Za-z0-9_./-]+", key) is not None and
            not key.startswith("/") and all(part not in ("", ".", "..") for part in key.split("/")))


def collect(metadata):
    binaries = {}
    helpers = set()
    for line in Path(metadata).read_text().splitlines():
        row = json.loads(line)
        if row.get("reason") != "compiler-artifact" or not row.get("executable"):
            continue
        path = binary_path(row["executable"])
        if row["profile"].get("test"):
            check(path not in binaries, "duplicate Cargo test binary")
            tests = inventory(path)
            skipped = inventory(path, True)
            check(set(skipped) <= set(tests), "invalid ignored inventory")
            binaries[path] = dict(tests=tests, ignored=skipped, source=source_key(row))
        elif row["target"].get("name") == "hans":
            helpers.add(path)
        else:
            raise RuntimeError(f"unhandled non-test executable {path}")
    check(binaries and helpers == {HELPER}, "missing test binaries or exact helper")
    paths = sorted(set(binaries) | helpers)
    for path in paths:
        linked = command("ldd", str(ROOT / path), env=test_env())
        check("not found" not in linked and str(TARGET) not in linked,
              "unarchived dynamic dependency; extend explicit ABI contract")
    return validate_manifest(dict(identity=identity(), binaries=binaries, helpers=sorted(helpers)))


def validate_timings(timings):
    check(isinstance(timings, dict) and set(timings) == {"format", "provenance", "sources"}
          and type(timings["format"]) is int and timings["format"] == 1, "invalid timing schema")
    provenance = timings["provenance"]
    check(isinstance(provenance, dict) and bool(provenance) and len(provenance) <= 16,
          "invalid timing provenance")
    sources = timings["sources"]
    check(isinstance(sources, dict) and len(sources) <= 2048, "invalid timing sources")
    for source, record in sources.items():
        check(valid_source(source) and isinstance(record, dict)
              and set(record) == {"passed", "ignored", "samples_ms"}, "invalid timing record")
        check(all(type(record[k]) is int and 0 <= record[k] <= 1000000 for k in ("passed", "ignored")),
              "invalid timing test counts")
        samples = record["samples_ms"]
        check(isinstance(samples, list) and len(samples) in (2, 3) and
              all(type(ms) is int and 0 <= ms <= 24 * 60 * 60 * 1000 for ms in samples),
              "invalid timing duration in milliseconds")
    return timings


def unique_keys(items):
    result = {}
    for key, value in items:
        check(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def read_timings(path):
    check(0 < path.stat().st_size <= MAX_TIMINGS_BYTES, "invalid timing file size")
    return validate_timings(json.loads(path.read_text(), object_pairs_hook=unique_keys))


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def fingerprint(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def read_small_json(path):
    check(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_REPORT_BYTES,
          "invalid or oversized report")
    return json.loads(path.read_text(), object_pairs_hook=unique_keys)


def write_small_json(path, value):
    data = canonical_json(value)
    check(0 < len(data) <= MAX_REPORT_BYTES, "report exceeds byte limit")
    with path.open("xb") as file:
        file.write(data)


def validate_manifest(manifest):
    check(isinstance(manifest, dict) and set(manifest) == {"identity", "binaries", "helpers"} and
          manifest["helpers"] == [HELPER], "invalid manifest or missing exact helper")
    binaries = manifest["binaries"]
    check(isinstance(binaries, dict) and 0 < len(binaries) <= 2048, "invalid manifest harnesses")
    for path, listing in binaries.items():
        check(isinstance(path, str) and PATH.fullmatch(path) and path != HELPER and
              isinstance(listing, dict) and set(listing) == {"tests", "ignored", "source"} and
              valid_source(listing["source"]), "invalid manifest harness identity")
        for key in ("tests", "ignored"):
            names = listing[key]
            check(isinstance(names, list) and all(isinstance(n, str) and bool(n) for n in names)
                  and names == sorted(set(names)), "invalid manifest test identities")
        check(set(listing["ignored"]) <= set(listing["tests"]), "invalid manifest ignored inventory")
    return manifest


def timing_weights(binaries, timings):
    # Unmatched (new/renamed/ambiguous/source count changed) targets receive
    # the largest matched duration, not zero. With no matches use count mode.
    counts = Counter(listing["source"] for listing in binaries.values())
    measured = {}
    for name, listing in binaries.items():
        source = listing["source"]
        entry = timings["sources"].get(source)
        if (counts[source] == 1 and entry is not None and
                entry["passed"] == len(listing["tests"]) - len(listing["ignored"]) and
                entry["ignored"] == len(listing["ignored"])):
            samples = sorted(entry["samples_ms"])
            median = samples[1] if len(samples) == 3 else sum(samples) // 2
            measured[name] = max(MIN_WEIGHT_MS, median)
    if not measured:
        return None, 0
    fallback = max(measured.values())
    return {name: measured.get(name, fallback) for name in binaries}, len(measured)


def partition(binaries, timings):
    # Whole libtest processes retain Cargo semantics, including nested ignored
    # child-process helpers. Use longest-processing-time first, with the original
    # deterministic count allocation when no historical weights match.
    estimate, _ = timing_weights(binaries, timings)
    if estimate is None:
        estimate = {n: len(binaries[n]["tests"]) - len(binaries[n]["ignored"]) for n in binaries}
        sort_weight = {n: len(binaries[n]["tests"]) for n in binaries}
    else:
        sort_weight = estimate
    bins = [[] for _ in range(SHARD_COUNT)]
    weights = [0] * SHARD_COUNT
    for name in sorted(binaries, key=lambda n: (-sort_weight[n], n)):
        index = min(range(SHARD_COUNT), key=lambda i: (weights[i], i))
        bins[index].append(name)
        weights[index] += estimate[name]
    return bins


def run_binary(path, listing):
    start = time.monotonic()
    result = subprocess.run([str(ROOT / path)], env=test_env(), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    print(result.stdout, flush=True)
    counts = SUMMARY.findall(result.stdout)
    expected = (len(listing["tests"]) - len(listing["ignored"]), 0, len(listing["ignored"]), 0, 0)
    check(result.returncode == 0 and counts and tuple(map(int, counts[-1])) == expected,
          f"libtest result mismatch in {path}")
    return dict(counts=list(expected), seconds=time.monotonic()-start)


def inventory_fingerprint(manifest):
    return fingerprint(dict(binaries=manifest["binaries"], helpers=manifest["helpers"]))


def run_shard(metadata, index, report, timings_file):
    check(1 <= index <= SHARD_COUNT, "invalid shard index")
    start = time.monotonic()
    manifest = collect(metadata)
    timings = read_timings(timings_file)
    signature = inventory_fingerprint(manifest)
    selected = partition(manifest["binaries"], timings)[index-1]
    discovery = time.monotonic()-start
    results = {name: run_binary(name, manifest["binaries"][name]) for name in selected}
    write_small_json(report, dict(manifest=manifest, inventory=signature, timings=fingerprint(timings),
                                  index=index, discovery_seconds=discovery,
                                  run_seconds=time.monotonic()-start-discovery, results=results))


def valid_seconds(seconds):
    return type(seconds) in (float, int) and math.isfinite(seconds) and seconds >= 0


def aggregate(reports, timings_file, baseline=None):
    timings = read_timings(timings_file)
    timings_sha = fingerprint(timings)
    current_identity = identity()
    reference = None
    if baseline is not None:
        reference = validate_manifest(read_small_json(baseline))
        check(reference["identity"] == current_identity, "Cargo baseline source/workspace/ABI/run mismatch")
    seen = set()
    times = []
    totals = [0] * 5
    for path in sorted(reports.glob("**/report.json")):
        report = read_small_json(path)
        index = report["index"]
        check(type(index) is int and 1 <= index <= SHARD_COUNT and index not in seen,
              "unknown or duplicate shard")
        seen.add(index)
        manifest = validate_manifest(report["manifest"])
        check(manifest["identity"] == current_identity and report["inventory"] == inventory_fingerprint(manifest)
              and report["timings"] == timings_sha, "shard inventory/timings/identity mismatch")
        if reference is None:
            reference = manifest
        check(manifest == reference, "full Cargo inventory differs between shards or serial baseline")
        expected = reference["binaries"]
        assigned = partition(expected, timings)[index-1]
        check(set(report["results"]) == set(assigned), "shard membership mismatch")
        for binary, result in report["results"].items():
            listing = expected[binary]
            counts = [len(listing["tests"]) - len(listing["ignored"]), 0, len(listing["ignored"]), 0, 0]
            check(result["counts"] == counts and all(type(n) is int for n in result["counts"]),
                  "shard reported unexpected test results")
            check(valid_seconds(result["seconds"]), "invalid binary duration")
            totals = [a+b for a, b in zip(totals, counts)]
        check(all(valid_seconds(report[k]) for k in ("discovery_seconds", "run_seconds")),
              "invalid shard durations")
        times.append(report["discovery_seconds"] + report["run_seconds"])
        print(f"shard={index}/{SHARD_COUNT} discovery_s={report['discovery_seconds']:.3f} run_s={report['run_seconds']:.3f}")
    check(seen == set(range(1, SHARD_COUNT+1)), "missing shard report")
    expected = reference["binaries"]
    check(totals == [sum(len(x["tests"]) - len(x["ignored"]) for x in expected.values()),
                     0, sum(len(x["ignored"]) for x in expected.values()), 0, 0],
          "aggregate test counts mismatch")
    _, matched = timing_weights(expected, timings)
    print(f"timing_matches={matched}/{len(expected)} provenance={json.dumps(timings['provenance'], sort_keys=True)}")
    if not matched:
        print("No matching timings; using deterministic count fallback")
    print(f"runners={SHARD_COUNT} max_discovery_run_s={max(times):.3f} sum_discovery_run_s={sum(times):.3f}")
    print(f"All {SHARD_COUNT} partitions covered identical Cargo and libtest inventories: "
          f"{totals[0]} passed, {totals[1]} failed, {totals[2]} ignored; "
          f"inventory_sha256={inventory_fingerprint(reference)}")
    if baseline is not None:
        print("Exact independent inventory matched successful serial Cargo baseline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("inventory")
    p.add_argument("metadata")
    p.add_argument("output", type=Path)
    p = sub.add_parser("run")
    p.add_argument("metadata")
    p.add_argument("index", type=int)
    p.add_argument("report", type=Path)
    p.add_argument("--timings", type=Path, default=TIMINGS_FILE)
    p = sub.add_parser("aggregate")
    p.add_argument("reports", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--timings", type=Path, default=TIMINGS_FILE)
    args = parser.parse_args()
    if args.action == "inventory":
        write_small_json(args.output, collect(args.metadata))
    elif args.action == "run":
        run_shard(args.metadata, args.index, args.report, args.timings)
    else:
        aggregate(args.reports, args.timings, args.baseline)


if __name__ == "__main__":
    main()
