#!/usr/bin/env python3
"""Experimental unprivileged libtest-binary sharding; not a replacement CI gate."""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import time
import zipfile

ROOT = Path.cwd().resolve()
TARGET = ROOT / "target/debug"
SUMMARY = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out")
ROW = re.compile(r"(.+): (test|benchmark)$")
PATH = re.compile(r"target/debug/(?:hans|deps/[A-Za-z0-9_.-]+|build/hans/[0-9a-f]{16}/out/[A-Za-z0-9_.-]+)$")
SHA = re.compile(r"[a-f0-9]{40}$")
MAX_MEMBER = 512 * 1024 * 1024
# The real benchmark measured 6.50 GiB of exact Cargo executables.
# Allow bounded headroom without changing the executable bytes or test profile.
MAX_ARCHIVE = 8 * 1024 * 1024 * 1024
MAX_COMPRESSED = 3 * 1024 * 1024 * 1024
DISK_RESERVE = 256 * 1024 * 1024
TIMINGS_FILE = Path(__file__).with_name("ci-rust-shard-timings.json")
MAX_TIMINGS_BYTES = 256 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024
MIN_WEIGHT_MS = 100
MODES = ("count", "time")
CONFIGURATIONS = (("count", 1), ("count", 2), ("count", 4), ("time", 2), ("time", 4))
LOCAL_CONFIGURATIONS = (2, 4)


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


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def binary_path(raw):
    path = Path(raw)
    check(path.is_absolute() and path.is_file() and not path.is_symlink(),
          "Cargo executable missing or not a regular file")
    rel = str(path.relative_to(ROOT))
    check(PATH.fullmatch(rel) and path.resolve() == path, f"unexpected artifact path: {rel}")
    check(path.stat().st_size <= MAX_MEMBER, "binary exceeds archive limit")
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
    check(binaries and helpers == {"target/debug/hans"}, "missing test binaries or exact helper")
    paths = sorted(set(binaries) | helpers)
    for path in paths:
        linked = command("ldd", str(ROOT / path), env=test_env())
        check("not found" not in linked and str(TARGET) not in linked,
              "unarchived dynamic dependency; extend explicit ABI contract")
    files = {path: dict(sha256=digest(ROOT / path), size=(ROOT / path).stat().st_size) for path in paths}
    return dict(identity=identity(), binaries=binaries, files=files)


def raw_budget(records):
    sizes = {name: data["size"] for name, data in records.items()}
    check(sizes and all(type(size) is int and 0 < size <= MAX_MEMBER for size in sizes.values()),
          "invalid or oversized executable")
    total = sum(sizes.values())
    largest = sorted(sizes, key=lambda n: (-sizes[n], n))[:5]
    print(f"executable_count={len(sizes)} raw_bytes={total} raw_limit={MAX_ARCHIVE}", flush=True)
    for name in largest:
        print(f"large_member_bytes={sizes[name]} {name}", flush=True)
    check(total <= MAX_ARCHIVE, f"archive raw budget exceeded: {total} > {MAX_ARCHIVE}")
    return total


def require_disk(path, needed):
    free = shutil.disk_usage(path).free
    check(free >= needed + DISK_RESERVE,
          f"insufficient disk headroom: free={free} needed={needed} reserve={DISK_RESERVE}")


def check_compressed(path):
    size = path.stat().st_size
    check(0 < size <= MAX_COMPRESSED, f"archive compressed budget exceeded: {size} > {MAX_COMPRESSED}")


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
        check(isinstance(samples, list) and len(samples) == 2 and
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


def pack(metadata, output, timings_file):
    start = time.monotonic()
    manifest = collect(metadata)
    manifest["timings"] = read_timings(timings_file)
    raw_bytes = raw_budget(manifest["files"])
    print(f"pack_free_bytes={shutil.disk_usage(output.parent).free} compressed_limit={MAX_COMPRESSED}", flush=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        for path, data in manifest["files"].items():
            # Deflate can expand slightly. Reserve the entire next member plus
            # 1 MiB overhead instead of assuming a compression ratio.
            require_disk(output.parent, data["size"] + 1024 * 1024)
            archive.write(ROOT / path, path)
            check_compressed(output)
    check_compressed(output)
    print(f"archive_bytes={output.stat().st_size} raw_bytes={raw_bytes} pack_seconds={time.monotonic()-start:.3f}", flush=True)


def restore(archive_name):
    check_compressed(archive_name)
    with zipfile.ZipFile(archive_name) as archive:
        names = archive.namelist()
        check(len(names) == len(set(names)) and "manifest.json" in names, "invalid archive inventory")
        check(archive.getinfo("manifest.json").file_size < 8 * 1024 * 1024, "manifest too large")
        manifest = json.loads(archive.read("manifest.json"))
        check(manifest["identity"] == identity(), "source/workspace/ABI/run mismatch")
        validate_timings(manifest["timings"])
        records = manifest["files"]
        check(set(names) == set(records) | {"manifest.json"}, "unexpected archive members")
        check(set(records) == set(manifest["binaries"]) | {"target/debug/hans"}, "missing test/helper member")
        raw_bytes = raw_budget(records)
        check(sum(archive.getinfo(n).file_size for n in records) == raw_bytes, "archive size inventory mismatch")
        print(f"restore_free_bytes={shutil.disk_usage(ROOT).free} archive_bytes={archive_name.stat().st_size}", flush=True)
        require_disk(ROOT, raw_bytes)
        for path, data in records.items():
            info = archive.getinfo(path)
            check(PATH.fullmatch(path) and info.file_size == data["size"] <= MAX_MEMBER, "invalid member")
            check(stat.S_ISREG(info.external_attr >> 16), "non-regular archive member")
            dest = ROOT / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            check(dest.parent.resolve() == dest.parent and not dest.exists() and not dest.is_symlink(),
                  "refusing to overwrite an existing artifact")
            with archive.open(info) as source, dest.open("xb") as target:
                shutil.copyfileobj(source, target)
            check(digest(dest) == data["sha256"], "archive member digest mismatch")
            dest.chmod(0o755)
            linked = command("ldd", str(dest), env=test_env())
            check("not found" not in linked and str(TARGET) not in linked, "ABI dependency mismatch")
        for path, listing in manifest["binaries"].items():
            check(inventory(path) == listing["tests"] and inventory(path, True) == listing["ignored"],
                  "restored discovery differs from build")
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
            measured[name] = max(MIN_WEIGHT_MS, sum(entry["samples_ms"]) // 2)
    if not measured:
        return None, 0
    fallback = max(measured.values())
    return {name: measured.get(name, fallback) for name in binaries}, len(measured)


def partition(binaries, total, mode="count", timings=None):
    # Whole libtest processes retain Cargo semantics, including nested ignored
    # child-process helpers. Preserve count-mode's original deterministic order
    # for direct comparison; time-mode uses longest-processing-time first.
    check(mode in MODES and total in (1, 2, 4), "invalid partition mode or count")
    estimate, _ = timing_weights(binaries, timings) if mode == "time" else (None, 0)
    if estimate is None:
        estimate = {n: len(binaries[n]["tests"]) - len(binaries[n]["ignored"]) for n in binaries}
        sort_weight = {n: len(binaries[n]["tests"]) for n in binaries}
    else:
        sort_weight = estimate
    bins = [[] for _ in range(total)]
    weights = [0] * total
    for name in sorted(binaries, key=lambda n: (-sort_weight[n], n)):
        index = min(range(total), key=lambda i: (weights[i], i))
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
    return dict(**listing, seconds=time.monotonic()-start)


def run(archive, total, index, report, mode):
    start = time.monotonic()
    manifest = restore(archive)
    extract = time.monotonic()-start
    selected = partition(manifest["binaries"], total, mode, manifest["timings"])[index-1]
    result = {name: run_binary(name, manifest["binaries"][name]) for name in selected}
    report.write_text(json.dumps(dict(identity=manifest["identity"], mode=mode, total=total, index=index,
                                      archive=digest(archive), extract_seconds=extract,
                                      run_seconds=time.monotonic()-start-extract, binaries=result),
                                 sort_keys=True))


def aggregate(archive, reports, baseline):
    check_compressed(archive)
    with zipfile.ZipFile(archive) as source:
        manifest = json.loads(source.read("manifest.json"))
    check(manifest["identity"] == identity(), "aggregate source mismatch")
    expected = manifest["binaries"]
    timings = validate_timings(manifest["timings"])
    estimate, matched = timing_weights(expected, timings)
    print(f"timing_matches={matched}/{len(expected)} provenance={json.dumps(timings['provenance'], sort_keys=True)}")
    if estimate is None:
        print("No matching timings; time mode uses deterministic count fallback")
    else:
        for total in (2, 4):
            allocation = partition(expected, total, "time", timings)
            print(f"estimated_time_ms runners={total} loads={[sum(estimate[n] for n in part) for part in allocation]}")
    reference = json.loads(baseline.read_text())
    check(reference["identity"] == manifest["identity"] and reference["binaries"] == expected,
          "Cargo baseline and archived discovery differ")
    expected_pairs = {(mode, n, i) for mode, n in CONFIGURATIONS for i in range(1, n+1)}
    seen = set()
    archive_digest = digest(archive)
    by_count = {key: [] for key in CONFIGURATIONS}
    by_binary = {}
    for path in sorted(reports.glob("**/report.json")):
        report = json.loads(path.read_text())
        key = (report["mode"], report["total"], report["index"])
        check(key in expected_pairs and key not in seen, "missing or duplicate shard")
        seen.add(key)
        check(report["identity"] == manifest["identity"] and report["archive"] == archive_digest,
              "report does not match archive")
        assigned = partition(expected, key[1], key[0], timings)[key[2]-1]
        check(set(report["binaries"]) == set(assigned), "shard membership mismatch")
        for binary, listing in report["binaries"].items():
            check(all(listing[k] == expected[binary][k] for k in ("tests", "ignored", "source")),
                  "test discovery differs")
        check(all(type(report[k]) in (int, float) and math.isfinite(report[k]) and report[k] >= 0
                  for k in ("extract_seconds", "run_seconds")), "invalid shard durations")
        by_count[key[:2]].append(report["extract_seconds"] + report["run_seconds"])
        for binary, listing in report["binaries"].items():
            check(type(listing["seconds"]) in (int, float) and math.isfinite(listing["seconds"])
                  and listing["seconds"] >= 0, "invalid binary duration")
            by_binary.setdefault(binary, []).append(listing["seconds"])
        print(f"mode={key[0]} shard={key[2]}/{key[1]} extract_s={report['extract_seconds']:.3f} run_s={report['run_seconds']:.3f}")
    check(seen == expected_pairs, "missing shard report")
    for (mode, total), times in by_count.items():
        print(f"mode={mode} runners={total} max_extract_run_s={max(times):.3f} sum_extract_run_s={sum(times):.3f}")
    print("Slowest binaries by mean runtime (s), across configurations:")
    means = {binary: sum(times)/len(times) for binary, times in by_binary.items()}
    for binary in sorted(means, key=lambda n: (-means[n], n))[:10]:
        print(f"{means[binary]:.3f} {binary} ({len(expected[binary]['tests'])} tests)")
    print("All count 1/2/4 and time 2/4 partitions covered identical libtest inventories, including ignored tests")


def inventory_fingerprint(manifest):
    # Independent clean builds may differ at the byte level. The ordinary
    # Cargo baseline supplies exact target paths, source paths, test names and
    # ignored names; compare all these, never just counts or an arbitrary subset.
    check(set(manifest["files"]) == set(manifest["binaries"]) | {"target/debug/hans"},
          "missing test/helper member")
    return fingerprint(dict(binaries=manifest["binaries"], files=sorted(manifest["files"])))


def run_local(metadata, total, index, report, timings_file):
    check(total in LOCAL_CONFIGURATIONS and 1 <= index <= total, "invalid local partition")
    start = time.monotonic()
    manifest = collect(metadata)
    timings = read_timings(timings_file)
    signature = inventory_fingerprint(manifest)
    selected = partition(manifest["binaries"], total, "time", timings)[index-1]
    discovery = time.monotonic()-start
    result = {name: run_binary(name, manifest["binaries"][name]) for name in selected}
    write_small_json(report, dict(kind="independent", identity=manifest["identity"],
                                  inventory=signature, timings=fingerprint(timings),
                                  total=total, index=index, discovery_seconds=discovery,
                                  run_seconds=time.monotonic()-start-discovery, binaries=result))


def valid_seconds(seconds):
    return type(seconds) in (float, int) and math.isfinite(seconds) and seconds >= 0


def aggregate_local(reports, baseline, timings_file):
    reference = read_small_json(baseline)
    check(reference["identity"] == identity(), "Cargo baseline source/workspace/ABI/run mismatch")
    expected = reference["binaries"]
    signature = inventory_fingerprint(reference)
    timings = read_timings(timings_file)
    timings_sha = fingerprint(timings)
    estimate, matched = timing_weights(expected, timings)
    print(f"timing_matches={matched}/{len(expected)} provenance={json.dumps(timings['provenance'], sort_keys=True)}")
    if estimate is None:
        print("No matching timings; time mode uses deterministic count fallback")
    expected_pairs = {(n, i) for n in LOCAL_CONFIGURATIONS for i in range(1, n+1)}
    seen = set()
    by_count = {n: [] for n in LOCAL_CONFIGURATIONS}
    by_binary = {}
    for path in sorted(reports.glob("**/report.json")):
        report = read_small_json(path)
        key = (report["total"], report["index"])
        check(all(type(k) is int for k in key) and key in expected_pairs and key not in seen,
              "unknown or duplicate independent shard")
        seen.add(key)
        check(report["kind"] == "independent" and report["identity"] == reference["identity"] and
              report["inventory"] == signature and report["timings"] == timings_sha,
              "independent shard inventory/timings/identity mismatch")
        assigned = partition(expected, key[0], "time", timings)[key[1]-1]
        check(set(report["binaries"]) == set(assigned), "independent shard membership mismatch")
        for binary, listing in report["binaries"].items():
            check(all(listing[k] == expected[binary][k] for k in ("tests", "ignored", "source")),
                  "independent test discovery differs")
            check(valid_seconds(listing["seconds"]), "invalid binary duration")
            by_binary.setdefault(binary, []).append(listing["seconds"])
        check(all(valid_seconds(report[k]) for k in ("discovery_seconds", "run_seconds")),
              "invalid independent shard durations")
        by_count[key[0]].append(report["discovery_seconds"] + report["run_seconds"])
        print(f"shard={key[1]}/{key[0]} discovery_s={report['discovery_seconds']:.3f} run_s={report['run_seconds']:.3f}")
    check(seen == expected_pairs, "missing independent shard report")
    for total, times in by_count.items():
        print(f"runners={total} max_discovery_run_s={max(times):.3f} sum_discovery_run_s={sum(times):.3f}")
    means = {binary: sum(times)/len(times) for binary, times in by_binary.items()}
    for binary in sorted(means, key=lambda n: (-means[n], n))[:10]:
        print(f"{means[binary]:.3f} {binary} ({len(expected[binary]['tests'])} tests)")
    print("All independent time-based 2/4 partitions covered identical Cargo and libtest inventories, including ignored tests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("pack")
    p.add_argument("metadata")
    p.add_argument("output", type=Path)
    p.add_argument("--timings", type=Path, default=TIMINGS_FILE)
    p = sub.add_parser("run")
    p.add_argument("archive", type=Path)
    p.add_argument("total", type=int, choices=(1, 2, 4))
    p.add_argument("index", type=int)
    p.add_argument("report", type=Path)
    p.add_argument("--mode", choices=MODES, default="count")
    p = sub.add_parser("aggregate")
    p.add_argument("archive", type=Path)
    p.add_argument("reports", type=Path)
    p.add_argument("baseline", type=Path)
    p = sub.add_parser("inventory")
    p.add_argument("metadata")
    p.add_argument("output", type=Path)
    p = sub.add_parser("run-local")
    p.add_argument("metadata")
    p.add_argument("total", type=int, choices=LOCAL_CONFIGURATIONS)
    p.add_argument("index", type=int)
    p.add_argument("report", type=Path)
    p.add_argument("--timings", type=Path, default=TIMINGS_FILE)
    p = sub.add_parser("aggregate-local")
    p.add_argument("reports", type=Path)
    p.add_argument("baseline", type=Path)
    p.add_argument("--timings", type=Path, default=TIMINGS_FILE)
    args = parser.parse_args()
    if args.action == "pack":
        pack(args.metadata, args.output, args.timings)
    elif args.action == "run":
        check(1 <= args.index <= args.total, "invalid partition")
        run(args.archive, args.total, args.index, args.report, args.mode)
    elif args.action == "inventory":
        write_small_json(args.output, collect(args.metadata))
    elif args.action == "run-local":
        run_local(args.metadata, args.total, args.index, args.report, args.timings)
    elif args.action == "aggregate-local":
        aggregate_local(args.reports, args.baseline, args.timings)
    else:
        aggregate(args.archive, args.reports, args.baseline)


if __name__ == "__main__":
    main()
