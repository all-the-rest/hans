#!/usr/bin/env python3
"""Exercise the release gate CLI against synthetic GitHub API responses."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
import io
import json
import subprocess
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import verify_release_ci as gate

REPO = "example/hans"
SHA = "a" * 40
WORKFLOW_ID = 101
RUN_ID = 202
BASE = f"repos/{REPO}/actions"
QUERY = urlencode({"branch": "main", "event": "push", "head_sha": SHA, "per_page": 100})


def pages(key, entries):
    return [{"total_count": len(entries), key: entries}]


def run(**changes):
    return {"id": RUN_ID, "run_number": 2, "run_attempt": 2, "workflow_id": WORKFLOW_ID,
            "head_sha": SHA, "head_branch": "main", "event": "push", "status": "completed",
            "conclusion": "success", "repository": {"full_name": REPO},
            "head_repository": {"full_name": REPO}, **changes}


def step(name):
    return dict(name=name, status="completed", conclusion="success")


def jobs():
    return [dict(id=i, run_id=RUN_ID, head_sha=SHA, head_branch="main", name=name,
                 status="completed", conclusion="success",
                 steps=[step(s) for s in sorted(gate.REQUIRED_STEPS.get(name, set()))])
            for i, name in enumerate(sorted(gate.REQUIRED), 1)] + [
        dict(id=50, run_id=RUN_ID, head_sha=SHA, head_branch="main", name="test-serial-fork",
             status="completed", conclusion="skipped", steps=[])]


def fixture():
    listing = pages("workflow_runs", [run(id=201, run_number=1, run_attempt=1), run()])
    return [
        (f"{BASE}/workflows/ci.yml", False,
         dict(id=WORKFLOW_ID, path=".github/workflows/ci.yml", state="active")),
        (f"{BASE}/workflows/{WORKFLOW_ID}/runs?{QUERY}", True, listing),
        (f"{BASE}/runs/{RUN_ID}/attempts/2/jobs?per_page=100", True, pages("jobs", jobs())),
        (f"{BASE}/workflows/{WORKFLOW_ID}/runs?{QUERY}", True, deepcopy(listing)),
    ]


class ReleaseGateTests(unittest.TestCase):
    def invoke(self, responses, expected, args=(REPO, SHA)):
        calls = 0

        def api(cmd, **kwargs):
            nonlocal calls
            url, paginated, result = responses[calls]
            calls += 1
            base = ["gh", "api", "--method", "GET", "--hostname", "github.com",
                    "-H", "Accept: application/vnd.github+json",
                    "-H", "X-GitHub-Api-Version: 2022-11-28"]
            self.assertEqual(cmd, base + (["--paginate", "--slurp"] if paginated else []) + [url])
            self.assertEqual(kwargs, dict(check=True, capture_output=True, text=True, timeout=60))
            if isinstance(result, Exception):
                raise result
            return subprocess.CompletedProcess(cmd, 0, json.dumps(result), "")

        out, err = io.StringIO(), io.StringIO()
        with patch.object(gate.subprocess, "run", side_effect=api), redirect_stdout(out), redirect_stderr(err):
            status = gate.main(list(args))
        self.assertEqual(status, expected, out.getvalue() + err.getvalue())
        if expected == 0:
            self.assertEqual(calls, len(responses))
            self.assertIn(f"run {RUN_ID}, attempt 2, commit {SHA}", out.getvalue())
        else:
            self.assertIn("Release blocked:", err.getvalue())
            self.assertNotIn("Verified exact", out.getvalue())
        return calls

    def test_exact_main_ci_including_latest_full_attempt(self):
        self.invoke(fixture(), 0)

    def test_failed_or_unfinished_newest_run_never_reuses_old_green(self):
        for status, conclusion in [("queued", None), ("in_progress", None),
                                   ("completed", "failure"), ("completed", "cancelled"),
                                   ("completed", "skipped"), ("completed", "neutral")]:
            with self.subTest(status=status, conclusion=conclusion):
                f = fixture()
                f[1][2][0]["workflow_runs"][-1].update(status=status, conclusion=conclusion)
                self.assertEqual(self.invoke(f, 1), 2)

    def test_wrong_run_identity(self):
        for change in ({"head_sha": "b" * 40}, {"event": "pull_request"}, {"head_branch": "feature"},
                       {"workflow_id": 404}, {"head_repository": {"full_name": "fork/hans"}},
                       {"repository": {"full_name": "different/hans"}}, {"run_attempt": 0}):
            f = fixture()
            f[1][2][0]["workflow_runs"][-1].update(change)
            self.assertEqual(self.invoke(f, 1), 2)

    def test_missing_or_incomplete_list(self):
        for bad in (pages("workflow_runs", []),
                    [{"total_count": 2, "workflow_runs": [run()]}],
                    [{"total_count": 1000, "workflow_runs": [run()]}],
                    {"total_count": 1, "workflow_runs": [run()]}):
            f = fixture()
            f[1] = (*f[1][:2], bad)
            self.assertEqual(self.invoke(f, 1), 2)

    def test_paginated_latest_run_selection(self):
        f = fixture()
        listing = [{"total_count": 2, "workflow_runs": [run(id=201, run_number=1, run_attempt=1)]},
                   {"total_count": 2, "workflow_runs": [run()]}]
        f[1] = (*f[1][:2], listing)
        f[3] = (*f[3][:2], deepcopy(listing))
        self.invoke(f, 0)

    def test_every_required_job_must_be_present_and_successful(self):
        for name in sorted(gate.REQUIRED):
            for conclusion in ("skipped", "failure", "cancelled", None):
                f = fixture()
                selected = next(j for j in f[2][2][0]["jobs"] if j["name"] == name)
                selected["conclusion"] = conclusion
                self.assertEqual(self.invoke(f, 1), 3)
            f = fixture()
            f[2] = (*f[2][:2], pages("jobs", [j for j in jobs() if j["name"] != name]))
            self.assertEqual(self.invoke(f, 1), 3)

    def test_root_check_steps_cannot_be_skipped_or_missing(self):
        for name, required in gate.REQUIRED_STEPS.items():
            for step_name in required:
                for omitted in (False, True):
                    f = fixture()
                    selected = next(j for j in f[2][2][0]["jobs"] if j["name"] == name)
                    if omitted:
                        selected["steps"] = [s for s in selected["steps"] if s["name"] != step_name]
                    else:
                        next(s for s in selected["steps"] if s["name"] == step_name)["conclusion"] = "skipped"
                    self.assertEqual(self.invoke(f, 1), 3)

    def test_backend_variant_build_and_smoke_are_mandatory(self):
        required = {"Build both shipped image variants", "Verify binary separation and API smoke"}
        self.assertIn("backend-variant", gate.REQUIRED)
        self.assertEqual(gate.REQUIRED_STEPS["backend-variant"], required)
        for name in sorted(required):
            for omit in (False, True):
                with self.subTest(step=name, omit=omit):
                    f = fixture()
                    backend = next(j for j in f[2][2][0]["jobs"] if j["name"] == "backend-variant")
                    if omit:
                        backend["steps"] = [s for s in backend["steps"] if s["name"] != name]
                    else:
                        next(s for s in backend["steps"] if s["name"] == name)["conclusion"] = "skipped"
                    self.assertEqual(self.invoke(f, 1), 3)

    def test_wrong_attempt_job_identity_and_duplicate(self):
        for change in ({"run_id": 404}, {"head_sha": "b" * 40},
                       {"head_branch": "feature"}, {"run_attempt": 1}):
            f = fixture()
            f[2][2][0]["jobs"][0].update(change)
            self.assertEqual(self.invoke(f, 1), 3)
        f = fixture()
        records = f[2][2][0]["jobs"]
        records.append(dict(records[0]))
        f[2][2][0]["total_count"] += 1
        self.assertEqual(self.invoke(f, 1), 3)

    def test_rerun_during_verification_rejects_stale_evidence(self):
        for change in ({"run_attempt": 3}, {"run_attempt": 3, "status": "queued", "conclusion": None}):
            f = fixture()
            f[3][2][0]["workflow_runs"][-1].update(change)
            self.assertEqual(self.invoke(f, 1), 4)

    def test_api_error_is_closed(self):
        f = fixture()
        f[0] = (*f[0][:2], subprocess.CalledProcessError(1, ["gh", "api"]))
        self.assertEqual(self.invoke(f, 1), 1)

    def test_input_and_workflow_identity(self):
        for args in ((REPO, "main"), ("../other", SHA), (REPO,)):
            self.assertEqual(self.invoke([], 1, args), 0)
        f = fixture()
        f[0][2]["path"] = ".github/workflows/similar.yml"
        self.assertEqual(self.invoke(f, 1), 1)


if __name__ == "__main__":
    unittest.main()
