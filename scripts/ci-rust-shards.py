#!/usr/bin/env python3
"""Experimental unprivileged libtest-binary sharding; not a replacement CI gate."""
import argparse
import hashlib
import json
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
# Previous full Hans targets occupy about 3.8 GiB of executables. Keep finite
# transfer/extraction budgets rather than silently dropping a Cargo target.
MAX_ARCHIVE = 6 * 1024 * 1024 * 1024
MAX_COMPRESSED = 3 * 1024 * 1024 * 1024
DISK_RESERVE = 256 * 1024 * 1024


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
            binaries[path] = dict(tests=tests, ignored=skipped)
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


def pack(metadata, output):
    start = time.monotonic()
    manifest = collect(metadata)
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


def partition(binaries, total):
    # Whole libtest processes retain Cargo semantics, including nested ignored
    # child-process helpers. Greedy count balancing is deterministic, not timing.
    bins = [[] for _ in range(total)]
    weights = [0] * total
    for name in sorted(binaries, key=lambda n: (-len(binaries[n]["tests"]), n)):
        index = min(range(total), key=lambda i: (weights[i], i))
        bins[index].append(name)
        weights[index] += len(binaries[name]["tests"]) - len(binaries[name]["ignored"])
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


def run(archive, total, index, report):
    start = time.monotonic()
    manifest = restore(archive)
    extract = time.monotonic()-start
    selected = partition(manifest["binaries"], total)[index-1]
    result = {name: run_binary(name, manifest["binaries"][name]) for name in selected}
    report.write_text(json.dumps(dict(identity=manifest["identity"], total=total, index=index,
                                      archive=digest(archive), extract_seconds=extract,
                                      run_seconds=time.monotonic()-start-extract, binaries=result),
                                 sort_keys=True))


def aggregate(archive, reports, baseline):
    check_compressed(archive)
    with zipfile.ZipFile(archive) as source:
        manifest = json.loads(source.read("manifest.json"))
    check(manifest["identity"] == identity(), "aggregate source mismatch")
    expected = manifest["binaries"]
    reference = json.loads(baseline.read_text())
    check(reference["identity"] == manifest["identity"] and reference["binaries"] == expected,
          "Cargo baseline and archived discovery differ")
    expected_pairs = {(n, i) for n in (1, 2, 4) for i in range(1, n+1)}
    seen = set()
    archive_digest = digest(archive)
    by_count = {1: [], 2: [], 4: []}
    by_binary = {}
    for path in sorted(reports.glob("**/report.json")):
        report = json.loads(path.read_text())
        key = (report["total"], report["index"])
        check(key in expected_pairs and key not in seen, "missing or duplicate shard")
        seen.add(key)
        check(report["identity"] == manifest["identity"] and report["archive"] == archive_digest,
              "report does not match archive")
        assigned = partition(expected, key[0])[key[1]-1]
        check(set(report["binaries"]) == set(assigned), "shard membership mismatch")
        for binary, listing in report["binaries"].items():
            check(all(listing[k] == expected[binary][k] for k in ("tests", "ignored")),
                  "test discovery differs")
        by_count[key[0]].append(report["extract_seconds"] + report["run_seconds"])
        for binary, listing in report["binaries"].items():
            by_binary.setdefault(binary, []).append(listing["seconds"])
        print(f"shard={key[1]}/{key[0]} extract_s={report['extract_seconds']:.3f} run_s={report['run_seconds']:.3f}")
    check(seen == expected_pairs, "missing shard report")
    for total, times in by_count.items():
        print(f"runners={total} max_extract_run_s={max(times):.3f} sum_extract_run_s={sum(times):.3f}")
    print("Slowest binaries by mean runtime (s), across configurations:")
    means = {binary: sum(times)/len(times) for binary, times in by_binary.items()}
    for binary in sorted(means, key=lambda n: (-means[n], n))[:10]:
        print(f"{means[binary]:.3f} {binary} ({len(expected[binary]['tests'])} tests)")
    print("All 1/2/4 partitions covered identical libtest inventories, including ignored tests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("pack")
    p.add_argument("metadata")
    p.add_argument("output", type=Path)
    p = sub.add_parser("run")
    p.add_argument("archive", type=Path)
    p.add_argument("total", type=int, choices=(1, 2, 4))
    p.add_argument("index", type=int)
    p.add_argument("report", type=Path)
    p = sub.add_parser("aggregate")
    p.add_argument("archive", type=Path)
    p.add_argument("reports", type=Path)
    p.add_argument("baseline", type=Path)
    p = sub.add_parser("inventory")
    p.add_argument("metadata")
    p.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "pack":
        pack(args.metadata, args.output)
    elif args.action == "run":
        check(1 <= args.index <= args.total, "invalid partition")
        run(args.archive, args.total, args.index, args.report)
    elif args.action == "inventory":
        args.output.write_text(json.dumps(collect(args.metadata), sort_keys=True))
    else:
        aggregate(args.archive, args.reports, args.baseline)


if __name__ == "__main__":
    main()
