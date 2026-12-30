#!/usr/bin/env python3
"""Exercise the actual production shard and result entrypoints with real Cargo."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("ci-rust-shards.py").resolve()
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ci_rust_shards", SCRIPT)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)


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
    "slow-e": listing("tests/e.rs", 3),
    "slow-f": listing("tests/f.rs", 2),
    "slow-g": listing("tests/g.rs", 1),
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
        "tests/e.rs": timing(26000, 3),
        "tests/f.rs": timing(25000, 2),
        "tests/g.rs": timing(24000, 1),
        "src/main.rs": timing(0, 0),
    },
})
weights, matches = module.timing_weights(binaries, timings)
assert matches == 9 and weights["zero"] == module.MIN_WEIGHT_MS
# Three real samples use the median, rejecting a single runner outlier;
# older recordings with two observations retain their original integer mean.
three = {**timings, "sources": {**timings["sources"],
    "tests/a.rs": {**timing(0, 7), "samples_ms": [100000, 30000, 20000]},
    "tests/b.rs": {**timing(0, 6), "samples_ms": [28000, 30001]},
}}
three_weights, three_matches = module.timing_weights(binaries, module.validate_timings(three))
assert three_matches == 9 and three_weights["slow-a"] == 30000 and three_weights["slow-b"] == 29000
for count in (0, 1, 4):
    try:
        module.validate_timings({**timings, "sources": {
            "src/lib.rs": {**timing(0, 698, 1), "samples_ms": [0] * count},
        }})
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"invalid sample count accepted: {count}")
def loads(parts):
    return [sum(weights[n] for n in group) for group in parts]


count = module.partition(binaries, {**timings, "sources": {}})
weighted = module.partition(binaries, timings)
assert max(loads(weighted)) < max(loads(count)), (weighted, count)
assert sorted(sum(weighted, [])) == sorted(binaries)
assert weighted == module.partition(dict(reversed(list(binaries.items()))), timings)
assert len(weighted) == module.SHARD_COUNT
# Unknown, changed-count and ambiguous source are conservatively weighted.
new = {**binaries, "unknown": listing("tests/new.rs", 1),
       "renamed-fast": listing("src/lib.rs", 700, 1),
       "changed": listing("tests/d.rs", 5)}
new_weights, matches = module.timing_weights(new, timings)
assert matches == 7 and all(new_weights[n] == 30000 for n in
                            ("unknown", "fast", "renamed-fast", "slow-d", "changed"))
empty_timings = {**timings, "sources": {}}
assert module.partition(binaries, empty_timings) == count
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
assert sum(v["passed"] for v in actual_timings["sources"].values()) == 1279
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
    shutil.rmtree(root / "target")
    # Each shard genuinely rebuilds from scratch, exercises absolute helper
    # paths, preserves ignored cases, and emits only the small complete report.
    def fresh_metadata():
        assert not (root / "target").exists()
        metadata = subprocess.check_output((*cargo, "--no-run", "--message-format=json"),
                                           text=True, env=env)
        (root / "metadata.json").write_text(metadata)

    reports = root / "reports"
    for index in range(1, module.SHARD_COUNT+1):
        fresh_metadata()
        path = reports / str(index) / "report.json"
        path.parent.mkdir(parents=True)
        runner("run", "metadata.json", index, path, "--timings", "timings.json")
        report = json.loads(path.read_text())
        assert report["manifest"] == before
        assert report["inventory"] == module.inventory_fingerprint(before)
        shutil.rmtree(root / "target")

    def aggregate(expected=0, baseline=False):
        args = ["aggregate", reports, "--timings", "timings.json"]
        if baseline:
            args += ["--baseline", "baseline.json"]
        return runner(*args, expected=expected)

    result = aggregate()
    assert "timing_matches=3/3" in result and "2 passed, 0 failed, 1 ignored" in result
    assert "Exact independent inventory matched successful serial Cargo baseline" in aggregate(baseline=True)
    path = reports / "4/report.json"
    original = path.read_text()
    report = json.loads(original)
    # Exact expected target assignment, complete identity, timing configuration
    # and result counts must survive the final gate without shortcuts.
    first_binary = next(iter(report["manifest"]["binaries"]))
    bad_manifest = json.loads(json.dumps(report["manifest"]))
    bad_manifest["binaries"][first_binary]["tests"].append("zz-extra")
    for changes in [
        {"inventory": "0"*64},
        {"timings": "0"*64},
        {"manifest": {**report["manifest"], "identity": {**report["manifest"]["identity"], "run_attempt": "wrong"}}},
        {"manifest": bad_manifest, "inventory": module.inventory_fingerprint(bad_manifest)},
        {"index": 0},
        {"index": True},
        {"discovery_seconds": -1},
        {"run_seconds": float("inf")},
        {"results": {"unexpected": {}}},
    ]:
        path.write_text(json.dumps({**report, **changes}))
        aggregate(expected=1)
    path.write_text('{"index": 4, "index": 4}')
    aggregate(expected=1)
    path.write_bytes(b" "* (module.MAX_REPORT_BYTES + 1))
    aggregate(expected=1)
    path.write_text(original)
    duplicate = reports / "duplicate/report.json"
    duplicate.parent.mkdir()
    duplicate.write_text(original)
    aggregate(expected=1)
    duplicate.unlink()
    path.unlink()
    aggregate(expected=1)
    path.write_text(original)
    aggregate(baseline=True)

    # Tampered counts in a nonempty selected shard must never pass aggregation.
    nonempty = next(p for p in reports.glob("*/report.json") if json.loads(p.read_text())["results"])
    original_nonempty = nonempty.read_text()
    altered = json.loads(original_nonempty)
    next(iter(altered["results"].values()))["counts"][0] += 1
    nonempty.write_text(json.dumps(altered))
    aggregate(expected=1)
    nonempty.write_text(original_nonempty)

    # A real failing test must fail the independent runner and not report
    # success; the exact helper must also exist before any selected test runs.
    fresh_metadata()
    partitions = module.partition(before["binaries"], fixture_timings)
    index = next(i+1 for i, binaries in enumerate(partitions) if
                 any(before["binaries"][name]["source"] == "src/lib.rs" for name in binaries))
    fail_report = root / "failed.json"
    runner("run", "metadata.json", index, fail_report, "--timings", "timings.json",
           expected=1, env={**env, "FAIL_FIXTURE": "1"})
    assert not fail_report.exists()
    (root / "target/debug/hans").unlink()
    runner("run", "metadata.json", index, fail_report, "--timings", "timings.json", expected=1)
    assert not fail_report.exists()
print("Four actual clean Cargo builds and production result gate verified: exact baseline/helper/ignored identities; malformed, missing, duplicate, oversized and mismatched reports rejected; failing test propagated")
