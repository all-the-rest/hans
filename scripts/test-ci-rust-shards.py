#!/usr/bin/env python3
"""Exercise the actual entrypoint with a tiny real Cargo workspace and helper."""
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
assert module.raw_budget(measured, module.MAX_INPUT) == 6800 * 1024 * 1024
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


def invoke(*args, expected=0, **kwargs):
    done = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if (done.returncode == 0) != (expected == 0):
        raise AssertionError(f"unexpected exit {done.returncode}: {args}\n{done.stdout}")
    return done.stdout


with tempfile.TemporaryDirectory(prefix="rust-shard-fixture-") as directory:
    root = Path(directory)
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "Cargo.toml").write_text('[package]\nname="hans"\nversion="0.0.0"\nedition="2021"\n[profile.dev]\ndebug="line-tables-only"\n')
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
    runner("pack", "metadata.json", "bundle.zip")
    before = json.loads((root / "baseline.json").read_text())
    with zipfile.ZipFile("bundle.zip") as bundle:
        packed = json.loads(bundle.read("manifest.json"))
        assert packed["source_files"] == before["files"]
        assert any(packed["files"][name]["size"] < original["size"]
                   for name, original in before["files"].items())
        for name, original in before["files"].items():
            assert module.digest(root / name) == original["sha256"]
    shutil.rmtree(root / "target")
    for n in (1, 2, 4):
        for i in range(1, n+1):
            report = root / "reports" / f"{n}-{i}" / "report.json"
            report.parent.mkdir(parents=True)
            runner("run", "bundle.zip", n, i, report)
            shutil.rmtree(root / "target")
    runner("aggregate", "bundle.zip", "reports", "baseline.json")
    # Missing shard must fail, even though all remaining reports passed.
    (root / "reports/4-4/report.json").unlink()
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
print("Synthetic real Cargo archive, helper, ignored tests, partitions, failed test, missing shard and tamper checks passed")
