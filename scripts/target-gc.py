#!/usr/bin/env python3
"""target-gc.py — keep a Cargo target/ directory below a size threshold.

WHY
---
Cargo has no native size limit for target/, and nothing ever removes
stale artefacts: every feature combination, profile, target triple and
rustc version leaves its outputs behind. Measured locally (2026-12-26):
prime-photos/target 32G, hex/target 45G, ratchet-cli/target 4.9G for a
single crate. The [profile.dev] snippet in Cargo.toml (line-tables-only
debug info, none for dependencies) shrinks new builds; this script bounds
the total by evicting the oldest untouched files whenever the directory
grows past the threshold.

HONEST LIMITS
-------------
This is a threshold cleanup AFTER builds, not a hard cap DURING a build:
a single cargo invocation can still write past the limit while it runs.
The next invocation of this script brings it back below. There is no
stable native Cargo knob for a hard cap (checked against the official
Cargo book, profiles/build-cache chapters, 2026-12-26).

SAFETY
------
- Only files untouched for at least --min-age-days (default 1) are
  evicted, oldest mtime first, whole files only. Cargo tolerates missing
  artefacts/incremental pieces by rebuilding the affected crate.
- If a rustc/cargo process of this project is running, the script
  refuses to delete anything.
- A lock file in the target dir prevents two gc runs at once.
- --dry-run changes nothing.

USAGE
-----
  scripts/target-gc.py [--max-gb N] [--min-age-days N] [--dry-run]
                       [--target-dir DIR]
Defaults: max from $TARGET_GC_MAX_GB or 5 GiB, target from
$CARGO_TARGET_DIR or ./target next to the workspace root (this script's
parent directory's parent, falling back to ./target).

Alternative considered: cargo-sweep (external tool, fingerprint-aware).
This script stays dependency-free on purpose; use cargo-sweep instead
if you prefer its exact semantics.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time


def log(msg: str) -> None:
    print(f"[{time.strftime('%F %T')}] target-gc: {msg}", flush=True)


def dir_size_and_files(root: str):
    """Total size (hardlink-aware) + list of (mtime, size, path)."""
    seen: set[tuple[int, int]] = set()
    total = 0
    files: list[tuple[float, int, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            files.append((st.st_mtime, st.st_size, p))
            if st.st_nlink > 1:
                key = (st.st_dev, st.st_ino)
                if key in seen:
                    continue
                seen.add(key)
            total += st.st_size
    return total, files


def project_build_running(root: str, target_abs: str) -> bool:
    """Best-effort: is cargo/rustc for this project currently running?"""
    try:
        out = subprocess.run(
            ["pgrep", "-fl", "cargo|rustc"],
            capture_output=True, text=True, timeout=10,
        ).stdout
    except Exception:
        return False  # pgrep unavailable: the age guard still applies
    for line in out.splitlines():
        if root in line or target_abs in line:
            return True
    return False


def prune_empty_dirs(root: str) -> None:
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False, followlinks=False):
        if dirpath == root:
            continue
        try:
            os.rmdir(dirpath)  # only succeeds when empty
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--max-gb", type=float,
                    default=float(os.environ.get("TARGET_GC_MAX_GB", "5")),
                    help="threshold in GiB (default: $TARGET_GC_MAX_GB or 5)")
    ap.add_argument("--min-age-days", type=float, default=1.0,
                    help="never evict files touched more recently (default 1)")
    ap.add_argument("--target-dir", default=None,
                    help="default: $CARGO_TARGET_DIR or <repo>/target")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(script_dir)
    target = args.target_dir or os.environ.get("CARGO_TARGET_DIR") or os.path.join(repo_root, "target")
    target_abs = os.path.abspath(target)
    max_bytes = int(args.max_gb * 1024 ** 3)
    min_age_s = args.min_age_days * 86400

    if not os.path.isdir(target_abs):
        log(f"no target dir at {target_abs} — nothing to do")
        return 0

    lock_path = os.path.join(target_abs, ".target-gc.lock")
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        log("another target-gc run is active (lock exists) — skipping")
        return 0
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)

    try:
        total, files = dir_size_and_files(target_abs)
        log(f"{target_abs}: {total / 1024**3:.2f} GiB (limit {args.max_gb:g} GiB, "
            f"{len(files)} files, dry_run={args.dry_run})")
        if total <= max_bytes:
            log("below threshold — nothing to do")
            return 0

        if project_build_running(repo_root, target_abs):
            log("cargo/rustc for this project is running — refusing to delete")
            return 0

        now = time.time()
        candidates = sorted(
            (f for f in files if now - f[0] >= min_age_s and f[2] != lock_path),
            key=lambda f: f[0],
        )
        log(f"evicting up to {len(candidates)} files untouched for "
            f">={args.min_age_days:g}d, oldest first ...")
        freed = 0
        removed = 0
        for _mtime, size, path in candidates:
            if total - freed <= max_bytes:
                break
            if args.dry_run:
                freed += size
                removed += 1
                continue
            try:
                os.remove(path)
                freed += size
                removed += 1
            except OSError as e:
                log(f"WARN: cannot remove {path}: {e}")
        if not args.dry_run:
            prune_empty_dirs(target_abs)
        log(f"{'would free' if args.dry_run else 'freed'} {freed / 1024**3:.2f} GiB "
            f"({removed} files); remaining ~{(total - freed) / 1024**3:.2f} GiB")
        if total - freed > max_bytes:
            log("note: still above threshold — remaining files are all "
                "recent (min-age guard) or the build is active; rerun later")
        return 0
    finally:
        try:
            os.remove(lock_path)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
