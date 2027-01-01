#!/usr/bin/env python3
"""Read-only, fail-closed proof of the complete CI for a release commit."""
import json
import re
import subprocess
import sys
from urllib.parse import urlencode


class GateError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise GateError(message)


def positive_int(value):
    return type(value) is int and value > 0


def read_api(endpoint, *, paginate=False):
    cmd = ["gh", "api", "--method", "GET", "--hostname", "github.com",
           "-H", "Accept: application/vnd.github+json",
           "-H", "X-GitHub-Api-Version: 2022-11-28"]
    if paginate:
        cmd += ["--paginate", "--slurp"]
    try:
        result = subprocess.run([*cmd, endpoint], check=True, capture_output=True,
                                text=True, timeout=60)
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise GateError("GitHub Actions metadata read failed") from None


def records(pages, key):
    require(isinstance(pages, list) and pages, "missing API pages")
    count = None
    result = []
    for page in pages:
        require(isinstance(page, dict), "malformed API page")
        total = page.get("total_count")
        require(type(total) is int and 0 <= total < 1000, "invalid or capped API count")
        require(count is None or total == count, "API count changed during pagination")
        count = total
        entries = page.get(key)
        require(isinstance(entries, list) and all(isinstance(x, dict) for x in entries),
                "malformed API entries")
        result.extend(entries)
    require(len(result) == count, "incomplete API pagination")
    return result


def same_repo(value, repo):
    return isinstance(value, dict) and value.get("full_name") == repo


SHARDS = {f"test-shards ({i})" for i in range(1, 5)}
REQUIRED = SHARDS | {"test-checks", "test", "tui", "tunnel",
                     "e2e", "ratchet", "backend-variant"}
REQUIRED_STEPS = {
    "backend-variant": {"Build both shipped image variants",
                        "Verify binary separation and API smoke"},
    "test-checks": {"Run cargo fmt --all -- --check",
                    "Run cargo clippy --locked --all-targets -- -D warnings",
                    "Test the sharding runner and aggregate gate",
                    "Test the shared UI block schema (excluded from the workspace)"},
    "test": {"Require the appropriate complete test path",
             "Verify identical complete inventories and all four shard results"},
    **{name: {"Compile the root Cargo test targets", "Execute the time-weighted partition"}
       for name in SHARDS},
}


def succeeded(record):
    return record.get("status") == "completed" and record.get("conclusion") == "success"


def verify(repo, commit):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repo),
            "invalid repository name")
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "expected an exact commit SHA")
    base = f"repos/{repo}/actions"
    workflow = read_api(f"{base}/workflows/ci.yml")
    require(isinstance(workflow, dict) and workflow.get("path") == ".github/workflows/ci.yml"
            and positive_int(workflow.get("id")) and workflow.get("state") == "active",
            "expected the active ci.yml workflow")
    workflow_id = workflow["id"]
    query = urlencode({"branch": "main", "event": "push", "head_sha": commit, "per_page": 100})

    def latest():
        runs = records(read_api(f"{base}/workflows/{workflow_id}/runs?{query}", paginate=True),
                       "workflow_runs")
        require(runs, "no Main-CI run for this exact commit")
        for run in runs:
            require(run.get("workflow_id") == workflow_id and run.get("head_sha") == commit
                    and run.get("head_branch") == "main" and run.get("event") == "push"
                    and same_repo(run.get("repository"), repo)
                    and same_repo(run.get("head_repository"), repo)
                    and all(positive_int(run.get(k)) for k in ("id", "run_number", "run_attempt")),
                    "unexpected workflow run identity")
        require(len({x["id"] for x in runs}) == len(runs)
                and len({x["run_number"] for x in runs}) == len(runs),
                "ambiguous workflow run list")
        run = max(runs, key=lambda x: x["run_number"])
        require(succeeded(run), "latest Main-CI run/attempt is not completed successfully")
        return run

    run = latest()
    run_id, attempt = run["id"], run["run_attempt"]
    jobs = records(read_api(f"{base}/runs/{run_id}/attempts/{attempt}/jobs?per_page=100",
                            paginate=True), "jobs")
    by_name = {}
    seen_ids = set()
    for job in jobs:
        name, job_id = job.get("name"), job.get("id")
        require(isinstance(name, str) and name and name not in by_name
                and positive_int(job_id) and job_id not in seen_ids,
                "ambiguous job list")
        require(job.get("run_id") == run_id and job.get("head_sha") == commit
                and job.get("head_branch") == "main"
                and job.get("run_attempt", attempt) == attempt, "unexpected CI job identity")
        by_name[name] = job
        seen_ids.add(job_id)
    for name in sorted(REQUIRED):
        require(name in by_name and succeeded(by_name[name]), f"required CI job not green: {name}")
        required_steps = REQUIRED_STEPS.get(name, set())
        if required_steps:
            steps = by_name[name].get("steps")
            require(isinstance(steps, list) and all(isinstance(x, dict) for x in steps),
                    f"missing step evidence: {name}")
            for step_name in sorted(required_steps):
                matches = [step for step in steps if step.get("name") == step_name]
                require(len(matches) == 1 and succeeded(matches[0]),
                        f"required CI step not green: {name} / {step_name}")
    fork = by_name.get("test-serial-fork", {})
    require(fork.get("status") == "completed" and fork.get("conclusion") == "skipped",
            "expected the fork-only serial path to be skipped on Main")
    # Detect a newly queued run or rerun while reading the attempt's jobs.
    confirmed = latest()
    require((confirmed["id"], confirmed["run_attempt"]) == (run_id, attempt),
            "Main-CI evidence changed during verification; rerun the release")
    return run_id, attempt


def main(args):
    try:
        require(len(args) == 2, "usage: verify_release_ci.py OWNER/REPO COMMIT")
        run_id, attempt = verify(*args)
        print(f"Verified exact Main-CI run {run_id}, attempt {attempt}, commit {args[1]}")
        return 0
    except GateError as error:
        print(f"Release blocked: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
