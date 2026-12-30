#!/usr/bin/env python3
"""Exercise the actual entrypoint with a tiny real Cargo workspace and helper."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

SCRIPT = Path(__file__).with_name("ci-rust-shards.py").resolve()

# Regression for real Hans' >2 GiB executable inventory. Numeric metadata
# checks require no multi-gigabyte synthetic files or local disk allocation.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ci_rust_shards", SCRIPT)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)
records = {f"member-{i}": {"size": 80 * 1024 * 1024} for i in range(50)}
assert module.raw_budget(records) == 4000 * 1024 * 1024
measured = {f"member-{i}": {"size": 100 * 1024 * 1024} for i in range(68)}
assert module.raw_budget(measured) == 6800 * 1024 * 1024
for invalid in [
    {f"member-{i}": {"size": 128 * 1024 * 1024} for i in range(65)},
    {"too-large": {"size": module.MAX_MEMBER + 1}},
]:
    try:
        module.raw_budget(invalid)
    except RuntimeError:
        pass
    else:
        raise AssertionError("oversized archive metadata accepted")


# LPT is deterministic and preserves every harness, unlike balancing by test
# count when a large fast unit-test binary hides several slow small suites.
def listing(source, n, ignored=0):
    tests = [f"test{i}" for i in range(n)]
    return dict(source=source, tests=tests, ignored=tests[:ignored])


def timing(ms, passed, ignored=0):
    return dict(samples_ms=[ms, ms], passed=passed, ignored=ignored)


binaries = {
    "fast": listing("src/lib.rs", 699, 1),
    "slow-a": listing("tests/a.rs", 7),
    "slow-b": listing("tests/b.rs", 6),
    "slow-c": listing("tests/c.rs", 5),
    "slow-d": listing("tests/d.rs", 4),
    "zero": listing("src/main.rs", 0),
}
timings = module.validate_timings({
    "format": 1, "provenance": {"test": "synthetic"},
    "sources": {
        "src/lib.rs": timing(10000, 698, 1),
        "tests/a.rs": timing(30000, 7),
        "tests/b.rs": timing(29000, 6),
        "tests/c.rs": timing(28000, 5),
        "tests/d.rs": timing(27000, 4),
        "src/main.rs": timing(0, 0),
    },
})
weights, matches = module.timing_weights(binaries, timings)
assert matches == 6 and weights["zero"] == module.MIN_WEIGHT_MS
def loads(parts):
    return [sum(weights[n] for n in group) for group in parts]


count = module.partition(binaries, 2)
weighted = module.partition(binaries, 2, "time", timings)
assert max(loads(weighted)) < max(loads(count)), (weighted, count)
assert sorted(sum(weighted, [])) == sorted(binaries)
assert weighted == module.partition(dict(reversed(list(binaries.items()))), 2, "time", timings)
for total in (1, 2, 4):
    assert sorted(sum(module.partition(binaries, total, "time", timings), [])) == sorted(binaries)
# Unknown, changed-count and ambiguous source are conservatively weighted.
new = {**binaries, "unknown": listing("tests/new.rs", 1),
       "renamed-fast": listing("src/lib.rs", 700, 1),
       "changed": listing("tests/d.rs", 5)}
new_weights, matches = module.timing_weights(new, timings)
assert matches == 4 and all(new_weights[n] == 30000 for n in
                            ("unknown", "fast", "renamed-fast", "slow-d", "changed"))
empty_timings = {**timings, "sources": {}}
assert module.partition(binaries, 2, "time", empty_timings) == count
for bad in (-1, float("nan"), float("inf"), True, 1.5, 24 * 60 * 60 * 1000 + 1):
    try:
        module.validate_timings({**timings, "sources": {
            "src/lib.rs": {**timing(0, 698, 1), "samples_ms": [0, bad]},
        }})
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"invalid duration accepted: {bad!r}")
actual_timings = module.read_timings(module.TIMINGS_FILE)
assert len(actual_timings["sources"]) == 67
assert sum(v["passed"] for v in actual_timings["sources"].values()) == 1268
assert sum(v["ignored"] for v in actual_timings["sources"].values()) == 2


def invoke(*args, expected=0, **kwargs):
    done = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if (done.returncode == 0) != (expected == 0):
        raise AssertionError(f"unexpected exit {done.returncode}: {args}\n{done.stdout}")
    return done.stdout


with tempfile.TemporaryDirectory(prefix="rust-shard-fixture-") as directory:
    root = Path(directory)
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "Cargo.toml").write_text('[package]\nname="hans"\nversion="0.0.0"\nedition="2021"\n[profile.dev]\ndebug=0\n')
    (root / "src/main.rs").write_text('fn main() { println!("helper"); }\n')
    (root / "src/lib.rs").write_text('''
#[test]
fn normal() { assert!(std::env::var("FAIL_FIXTURE").is_err()); }
#[test]
#[ignore]
fn must_stay_ignored() { panic!("ignored"); }
''')
    (root / "tests/helper.rs").write_text('''
#[test]
fn helper_and_workspace() {
    assert_eq!(std::env::current_dir().unwrap().to_str().unwrap(), env!("CARGO_MANIFEST_DIR"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hans")).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"helper\\n");
}
''')
    env = dict(os.environ)
    env.pop("CARGO_TARGET_DIR", None)
    env.pop("FAIL_FIXTURE", None)
    os.chdir(root)
    invoke("git", "init", "-q")
    invoke("git", "add", ".")
    invoke("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
           "commit", "-qm", "synthetic fixture")
    invoke("cargo", "+1.100.1", "generate-lockfile", "--offline", env=env)
    cargo = ("cargo", "+1.100.1", "test", "--offline", "--locked", "--all-targets")
    baseline = invoke(*cargo, env=env)
    assert "1 passed; 0 failed; 1 ignored" in baseline
    metadata = subprocess.check_output((*cargo, "--no-run", "--message-format=json"), text=True, env=env)
    (root / "metadata.json").write_text(metadata)
    def runner(*args, **kwargs):
        return invoke(sys.executable, str(SCRIPT), *map(str, args), env=kwargs.pop("env", env), **kwargs)
    runner("inventory", "metadata.json", "baseline.json")
    before = json.loads((root / "baseline.json").read_text())
    source_timings = {}
    for i, listing in enumerate(before["binaries"].values()):
        source_timings[listing["source"]] = timing(
            (i + 1) * 10000, len(listing["tests"]) - len(listing["ignored"]), len(listing["ignored"]))
    assert set(source_timings) == {"src/lib.rs", "src/main.rs", "tests/helper.rs"}
    fixture_timings = {**timings, "sources": source_timings}
    (root / "timings.json").write_text(json.dumps(fixture_timings))
    runner("pack", "metadata.json", "bundle.zip", "--timings", "timings.json")
    (root / "duplicate-timings.json").write_text('{"format": 1, "format": 1}')
    runner("pack", "metadata.json", "duplicate.zip", "--timings", "duplicate-timings.json", expected=1)
    assert not (root / "duplicate.zip").exists()
    with zipfile.ZipFile("bundle.zip") as bundle:
        packed = json.loads(bundle.read("manifest.json"))
        assert packed["files"] == before["files"]
        assert packed["timings"] == fixture_timings
        for name, original in before["files"].items():
            data = bundle.read(name)
            assert len(data) == original["size"]
            assert hashlib.sha256(data).hexdigest() == original["sha256"]
            assert module.digest(root / name) == original["sha256"]
    shutil.rmtree(root / "target")
    for mode, n in module.CONFIGURATIONS:
        for i in range(1, n+1):
            report = root / "reports" / f"{mode}-{n}-{i}" / "report.json"
            report.parent.mkdir(parents=True)
            runner("run", "bundle.zip", n, i, report, "--mode", mode)
            shutil.rmtree(root / "target")
    result = runner("aggregate", "bundle.zip", "reports", "baseline.json")
    assert "timing_matches=3/3" in result and "mode=time runners=4" in result
    # Mislabeled or missing time-based shard must fail, even if count passes.
    mislabeled = root / "reports/time-4-4/report.json"
    original = mislabeled.read_text()
    mislabeled.write_text(json.dumps({**json.loads(original), "mode": "count"}))
    runner("aggregate", "bundle.zip", "reports", "baseline.json", expected=1)
    mislabeled.unlink()
    runner("aggregate", "bundle.zip", "reports", "baseline.json", expected=1)
    # A genuine failing test must fail the executable runner and not report success.
    fail_report = root / "failed.json"
    runner("run", "bundle.zip", 1, 1, fail_report, expected=1, env={**env, "FAIL_FIXTURE": "1"})
    assert not fail_report.exists()
    shutil.rmtree(root / "target")
    # Digest mismatch: change verified helper bytes without changing manifest.
    with zipfile.ZipFile("bundle.zip") as original, zipfile.ZipFile("tampered.zip", "w") as tampered:
        for record in original.infolist():
            content = original.read(record)
            if record.filename == "target/debug/hans":
                content = b"X" + content[1:]
            tampered.writestr(record, content)
    runner("run", "tampered.zip", 1, 1, fail_report, expected=1)
    shutil.rmtree(root / "target")
    # Each independent shard rebuilds from scratch. The real executable entry
    # point discovers every harness but runs only the selected partition;
    # neither the archive nor a previously built target directory is reused.
    def fresh_metadata():
        assert not (root / "target").exists()
        metadata = subprocess.check_output((*cargo, "--no-run", "--message-format=json"),
                                           text=True, env=env)
        (root / "metadata.json").write_text(metadata)

    local_reports = root / "local-reports"
    for total in module.LOCAL_CONFIGURATIONS:
        for index in range(1, total+1):
            fresh_metadata()
            path = local_reports / f"{total}-{index}" / "report.json"
            path.parent.mkdir(parents=True)
            runner("run-local", "metadata.json", total, index, path, "--timings", "timings.json")
            assert json.loads(path.read_text())["inventory"] == module.inventory_fingerprint(before)
            shutil.rmtree(root / "target")

    def aggregate_local(expected=0):
        return runner("aggregate-local", local_reports, "baseline.json", "--timings", "timings.json",
                      expected=expected)

    result = aggregate_local()
    assert "timing_matches=3/3" in result and "runners=4 max_discovery_run_s" in result
    path = local_reports / "4-4/report.json"
    original = path.read_text()
    report = json.loads(original)
    # The result gate checks exact expected partition membership, timing config,
    # full baseline inventory, source/run identity and finite durations.
    for changes in [
        {"inventory": "0"*64},
        {"timings": "0"*64},
        {"identity": {**report["identity"], "run_attempt": "wrong"}},
        {"kind": "archived"},
        {"index": 0},
        {"total": True},
        {"discovery_seconds": -1},
        {"run_seconds": float("inf")},
        {"binaries": {"unexpected": {}}},
    ]:
        path.write_text(json.dumps({**report, **changes}))
        aggregate_local(expected=1)
    path.write_text('{"total": 4, "total": 4}')
    aggregate_local(expected=1)
    path.write_bytes(b" "* (module.MAX_REPORT_BYTES + 1))
    aggregate_local(expected=1)
    path.write_text(original)
    duplicate = local_reports / "duplicate/report.json"
    duplicate.parent.mkdir()
    duplicate.write_text(original)
    aggregate_local(expected=1)
    duplicate.unlink()
    path.unlink()
    aggregate_local(expected=1)
    path.write_text(original)
    aggregate_local()

    # Real failing test in an independently compiled selected harness must
    # fail the shard and leave no successful report, not merely fail a parser.
    fresh_metadata()
    partitions = module.partition(before["binaries"], 2, "time", fixture_timings)
    index = next(i+1 for i, binaries in enumerate(partitions) if
                 any(before["binaries"][name]["source"] == "src/lib.rs" for name in binaries))
    runner("run-local", "metadata.json", 2, index, fail_report, "--timings", "timings.json",
           expected=1, env={**env, "FAIL_FIXTURE": "1"})
    assert not fail_report.exists()
    # A missing original helper is rejected during discovery before any tests.
    (root / "target/debug/hans").unlink()
    runner("run-local", "metadata.json", 2, index, fail_report, "--timings", "timings.json", expected=1)
    assert not fail_report.exists()
    shutil.rmtree(root / "target")
print("Synthetic Cargo archive and six independent clean-build partitions passed; exact inventory/helper/ignored tests, timing fallback, missing/duplicate/oversized/mismatched reports and real failing tests verified")
