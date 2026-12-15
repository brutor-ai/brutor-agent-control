#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The flake report: tests that failed on a commit and then passed on the same commit.

A test is flaky when one commit's CI fails it and a re-run of the same commit passes it: the
code did not change, the result did. This report reads a branch's CI history (default: `main`,
the last 30 days) from GitHub with the `gh` command line, read only, and lists every such test
with each failure that shows it, so it can be fixed within the flake budget
(CONTRIBUTING.md, "Flaky tests").

Where a re-run is seen:
  - a run's later attempt (GitHub's "Re-run jobs") passes a job an earlier attempt failed;
  - a later run of the same workflow on the same commit passes a job an earlier run failed.

For each failed job of such a pair, the failed attempt's log names the tests that failed:
nextest (`FAIL`, `TIMEOUT`, `SIGSEGV`, ... lines), `cargo test` (`test x ... FAILED`), pytest
(`FAILED x`), Vitest (`FAIL x > name`), Playwright (`[project] > file:line > title`) and
`dotnet test` (`Failed x [...]`). A job that failed without a test failure in its log (a build
step, a timeout of the job, the runner lost) is listed as the job itself, marked `(job)`.

    python3 scripts/flaky_tests.py [--repo OWNER/NAME] [--branch main] [--days 30]
                                   [--budget-days 7] [--json FILE] [--markdown FILE]
    python3 scripts/flaky_tests.py --self-test

Prints the report. Exit status: 0 when no flaky test was seen in the window, 1 when one was
(the weekly job then fails, which notifies the owner), 2 when GitHub could not be read.
Standard library only; nothing is written to GitHub.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field

# --------------------------------------------------------------------------------------------
# Reading test failures from a job log
# --------------------------------------------------------------------------------------------

_ANSI = re.compile(r"(?:\x1b|\^\[)\[[0-9;]*[A-Za-z]")
# `gh run view --log` prefixes each line with the job and step names and a timestamp.
_GH_PREFIX = re.compile(r"^[^\t]*\t[^\t]*\t")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ?")

_PATTERNS = [
    # nextest: `FAIL [   1.234s] (12/345) binary test::path`
    ("nextest", re.compile(
        r"^\s*(?:FAIL|TIMEOUT|SIGSEGV|SIGABRT|SIGKILL|SIGTERM|SIGBUS|LEAK-FAIL)"
        r"(?: \[[^\]]*\])?(?: \(\d+/\d+\))? (\S+) (\S+)\s*$")),
    # cargo test (libtest): `test path::name ... FAILED`
    ("cargo", re.compile(r"^\s*test (\S+) \.\.\. FAILED\s*$")),
    # pytest short summary: `FAILED tests/x.py::test_y - reason`, `ERROR tests/x.py::test_y`
    ("pytest", re.compile(r"^(?:FAILED|ERROR) (\S+::\S+)(?: - .*)?\s*$")),
    # Vitest: ` FAIL  src/x.test.ts > suite > name`
    ("vitest", re.compile(r"^\s*FAIL\s+(\S+\.(?:test|spec)\.[cm]?[jt]sx?) > (.+?)\s*$")),
    # Playwright summary: `  1) [chromium] › e2e/x.spec.ts:12:3 › title`
    ("playwright", re.compile(r"^\s*\d+\) \[([^\]]+)\] [›>] (\S+?):\d+:\d+ [›>] (.+?)\s*$")),
    # dotnet test: `  Failed Namespace.Class.Method [12 ms]`
    ("dotnet", re.compile(r"^\s*Failed (\S+) \[[^\]]*\]\s*$")),
]


def clean_line(line: str) -> str:
    line = _GH_PREFIX.sub("", line, count=1)
    line = _TIMESTAMP.sub("", line, count=1)
    return _ANSI.sub("", line).rstrip("\r\n")


def failed_tests(log: str) -> list[str]:
    """The tests a job log says failed, each once, in the order first seen."""
    seen: dict[str, None] = {}
    nextest_seen = False
    for raw in log.splitlines():
        line = clean_line(raw)
        for kind, pattern in _PATTERNS:
            m = pattern.match(line)
            if not m:
                continue
            if kind == "nextest":
                nextest_seen = True
                name = f"{m.group(1)} {m.group(2)}"
            elif kind == "cargo":
                # nextest repeats libtest's own line in a failure's output; it names nothing new.
                if nextest_seen:
                    break
                name = m.group(1)
            elif kind == "vitest":
                name = f"{m.group(1)} > {m.group(2)}"
            elif kind == "playwright":
                name = f"[{m.group(1)}] {m.group(2)} > {m.group(3)}"
            else:
                name = m.group(1)
            seen.setdefault(name, None)
            break
    return list(seen)


# --------------------------------------------------------------------------------------------
# Pairing a failure with a pass of the same commit
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Job:
    workflow: str
    name: str
    sha: str
    run_id: int
    attempt: int
    job_id: int
    conclusion: str
    started_at: str
    url: str


def flaky_jobs(jobs: list[Job]) -> list[Job]:
    """Every failed job whose workflow, name and commit pass in a later attempt or run."""
    by_key: dict[tuple[str, str, str], list[Job]] = defaultdict(list)
    for j in jobs:
        by_key[(j.workflow, j.name, j.sha)].append(j)
    out = []
    for group in by_key.values():
        group.sort(key=lambda j: (j.started_at, j.run_id, j.attempt))
        for i, j in enumerate(group):
            if j.conclusion not in ("failure", "timed_out"):
                continue
            if any(later.conclusion == "success" for later in group[i + 1:]):
                out.append(j)
    return out


@dataclass
class Flake:
    test: str
    sightings: list[Job] = field(default_factory=list)

    @property
    def first_seen(self) -> str:
        return min(j.started_at for j in self.sightings)

    @property
    def last_seen(self) -> str:
        return max(j.started_at for j in self.sightings)


def collect(flaky: list[Job], log_of) -> list[Flake]:
    """The flaky tests of `flaky` jobs; `log_of(job)` gives a job's log (None: unavailable)."""
    found: dict[str, Flake] = {}
    for job in flaky:
        log = log_of(job)
        tests = failed_tests(log) if log else []
        names = [f"{job.workflow} / {job.name}: {t}" for t in tests] or [
            f"{job.workflow} / {job.name} (job){'' if log else ' (log unavailable)'}"
        ]
        for name in names:
            found.setdefault(name, Flake(name)).sightings.append(job)
    return sorted(found.values(), key=lambda f: (f.first_seen, f.test))


# --------------------------------------------------------------------------------------------
# GitHub, read only
# --------------------------------------------------------------------------------------------


class GitHubError(Exception):
    pass


def gh_json(args: list[str]):
    try:
        done = subprocess.run(["gh", *args], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or str(e)
        raise GitHubError(f"gh {' '.join(args)}: {detail.strip()}") from e
    return json.loads(done.stdout)


def runs_of(repo: str, branch: str, since: dt.datetime) -> list[dict]:
    runs, page = [], 1
    created = f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    while True:
        got = gh_json(["api", "-X", "GET", f"repos/{repo}/actions/runs",
                       "-f", f"branch={branch}", "-f", f"created={created}",
                       "-f", "per_page=100", "-f", f"page={page}"])
        batch = got.get("workflow_runs", [])
        runs.extend(batch)
        if len(batch) < 100:
            return runs
        page += 1


def jobs_of(repo: str, run: dict) -> list[Job]:
    jobs = []
    for attempt in range(1, int(run.get("run_attempt") or 1) + 1):
        page = 1
        while True:
            got = gh_json(["api", "-X", "GET",
                           f"repos/{repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs",
                           "-f", "per_page=100", "-f", f"page={page}"])
            batch = got.get("jobs", [])
            for j in batch:
                jobs.append(Job(
                    workflow=run.get("name") or "",
                    name=j.get("name") or "",
                    sha=run.get("head_sha") or "",
                    run_id=int(run["id"]),
                    attempt=attempt,
                    job_id=int(j["id"]),
                    conclusion=j.get("conclusion") or "",
                    started_at=j.get("started_at") or run.get("created_at") or "",
                    url=j.get("html_url") or "",
                ))
            if len(batch) < 100:
                break
            page += 1
    return jobs


def log_from_github(repo: str):
    def log_of(job: Job) -> str | None:
        try:
            done = subprocess.run(
                ["gh", "run", "view", "--job", str(job.job_id), "--log", "-R", repo],
                check=True, capture_output=True, text=True, errors="replace",
            )
        except (OSError, subprocess.CalledProcessError):
            return None
        return done.stdout or None
    return log_of


# --------------------------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------------------------


def days_between(earlier: str, now: dt.datetime) -> int:
    t = dt.datetime.fromisoformat(earlier.replace("Z", "+00:00"))
    return (now - t).days


def markdown(flakes: list[Flake], branch: str, days: int, budget: int, now: dt.datetime) -> str:
    lines = [f"# Flaky tests on `{branch}`, the last {days} days", ""]
    if not flakes:
        lines.append("No test failed and then passed on the same commit.")
        return "\n".join(lines) + "\n"
    lines += [
        f"{len(flakes)} flaky test(s). The flake budget: fixed within {budget} days of the "
        "first sighting (CONTRIBUTING.md, \"Flaky tests\").",
        "",
        "| Test | Seen | First seen | Age (days) | Over budget | Failed runs |",
        "|---|---|---|---|---|---|",
    ]
    for f in flakes:
        age = days_between(f.first_seen, now)
        links = ", ".join(f"[{j.run_id}/{j.attempt}]({j.url})" if j.url else f"{j.run_id}/{j.attempt}"
                          for j in f.sightings)
        lines.append(f"| `{f.test}` | {len(f.sightings)} | {f.first_seen[:10]} | {age} | "
                     f"{'yes' if age > budget else 'no'} | {links} |")
    return "\n".join(lines) + "\n"


def as_json(flakes: list[Flake], budget: int, now: dt.datetime) -> list[dict]:
    return [{
        "test": f.test,
        "seen": len(f.sightings),
        "first_seen": f.first_seen,
        "last_seen": f.last_seen,
        "over_budget": days_between(f.first_seen, now) > budget,
        "failures": [{"run": j.run_id, "attempt": j.attempt, "job": j.job_id, "sha": j.sha,
                      "url": j.url} for j in f.sightings],
    } for f in flakes]


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        self_test()
        return 0
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--repo", help="OWNER/NAME; default: $GITHUB_REPOSITORY, else this checkout's "
                   "GitHub repository (gh repo view)")
    p.add_argument("--branch", default="main")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--budget-days", type=int, default=7)
    p.add_argument("--json", dest="json_out")
    p.add_argument("--markdown", dest="markdown_out")
    a = p.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        a.repo = a.repo or os.environ.get("GITHUB_REPOSITORY") or gh_json(
            ["repo", "view", "--json", "nameWithOwner"])["nameWithOwner"]
        runs = runs_of(a.repo, a.branch, now - dt.timedelta(days=a.days))
        jobs = [j for r in runs for j in jobs_of(a.repo, r)]
    except GitHubError as e:
        print(f"cannot read the CI history: {e}", file=sys.stderr)
        return 2
    flakes = collect(flaky_jobs(jobs), log_from_github(a.repo))
    report = markdown(flakes, a.branch, a.days, a.budget_days, now)
    print(report, end="")
    if a.markdown_out:
        with open(a.markdown_out, "w", encoding="utf-8") as fh:
            fh.write(report)
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(as_json(flakes, a.budget_days, now), fh, indent=2)
            fh.write("\n")
    return 1 if flakes else 0


# --------------------------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------------------------


def self_test() -> None:
    gh = "Tests\tRun the suite\t2026-12-06T16:56:53.9187061Z "
    log = "\n".join([
        gh + "^[[31;1m        FAIL^[[0m [ 149.808s] (7682/9036) ^[[35;1mbrutor-gateway-core::integration"
             "^[[0m ^[[36mrun_policy_backtest^[[0m^[[36m::^[[0m^[[34;1ma_full_window^[[0m",
        gh + "    test run_policy_backtest::a_full_window ... FAILED",
        gh + "\x1b[31;1m     TIMEOUT\x1b[0m [ 300.002s] brutor-gateway-core::integration instance_lease::x",
        gh + "        FAIL [   1.000s] (1/2) brutor-gateway-core::integration run_policy_backtest::a_full_window",
        gh + "     Summary [3289.410s] 9036 tests run: 9035 passed, 1 failed",
    ])
    assert failed_tests(log) == [
        "brutor-gateway-core::integration run_policy_backtest::a_full_window",
        "brutor-gateway-core::integration instance_lease::x",
    ], failed_tests(log)
    # libtest alone (no nextest): its own lines name the tests.
    assert failed_tests("test a::b ... FAILED\ntest a::c ... ok\n") == ["a::b"]
    assert failed_tests(
        "FAILED tests/test_x.py::test_y - AssertionError: no\nERROR tests/test_z.py::test_w\n"
        "FAILED (failures=1)\n"
    ) == ["tests/test_x.py::test_y", "tests/test_z.py::test_w"]
    assert failed_tests(" FAIL  src/a/b.test.tsx > Panel > shows the rows\n") == [
        "src/a/b.test.tsx > Panel > shows the rows"]
    assert failed_tests("  1) [chromium] › e2e/login.spec.ts:12:3 › signs in\n") == [
        "[chromium] e2e/login.spec.ts > signs in"]
    assert failed_tests("  Failed Brutor.Sdk.Tests.ClientTests.Retries [12 ms]\n") == [
        "Brutor.Sdk.Tests.ClientTests.Retries"]
    assert failed_tests("everything passed\n") == []

    def job(name, sha, run, attempt, conclusion, started, workflow="Core Gateway"):
        return Job(workflow, name, sha, run, attempt, run * 10 + attempt, conclusion, started, "")

    jobs = [
        # A re-run attempt passes what the first attempt failed: flaky.
        job("Tests", "s1", 1, 1, "failure", "2026-12-01T10:00:00Z"),
        job("Tests", "s1", 1, 2, "success", "2026-12-01T12:00:00Z"),
        # A later run of the same commit passes it: flaky.
        job("Clippy", "s2", 2, 1, "timed_out", "2026-12-02T10:00:00Z"),
        job("Clippy", "s2", 3, 1, "success", "2026-12-02T11:00:00Z"),
        # Fails on every attempt: a real failure, not a flake.
        job("Tests", "s3", 4, 1, "failure", "2026-12-03T10:00:00Z"),
        job("Tests", "s3", 4, 2, "failure", "2026-12-03T11:00:00Z"),
        # Passed first, failed later: the later failure is not shown to be a flake by a pass.
        job("Format", "s4", 5, 1, "success", "2026-12-04T10:00:00Z"),
        job("Format", "s4", 5, 2, "failure", "2026-12-04T11:00:00Z"),
        # The same job name of another workflow does not pair with it.
        job("Tests", "s5", 6, 1, "failure", "2026-12-05T10:00:00Z", workflow="Control Plane"),
        job("Tests", "s5", 7, 1, "success", "2026-12-05T11:00:00Z"),
        # A fix on a new commit is not a re-run.
        job("Tests", "s6", 8, 1, "failure", "2026-12-06T10:00:00Z"),
        job("Tests", "s7", 9, 1, "success", "2026-12-06T11:00:00Z"),
        # A cancelled attempt is neither a failure nor a pass.
        job("Tests", "s8", 10, 1, "cancelled", "2026-12-07T10:00:00Z"),
        job("Tests", "s8", 10, 2, "success", "2026-12-07T11:00:00Z"),
    ]
    flaky = flaky_jobs(jobs)
    assert [(j.run_id, j.attempt) for j in flaky] == [(1, 1), (2, 1)], flaky
    logs = {11: log, 21: None}
    flakes = collect(flaky, lambda j: logs.get(j.job_id))
    # Oldest first sighting first; one sighting's tests by name.
    assert [f.test for f in flakes] == [
        "Core Gateway / Tests: brutor-gateway-core::integration instance_lease::x",
        "Core Gateway / Tests: brutor-gateway-core::integration run_policy_backtest::a_full_window",
        "Core Gateway / Clippy (job) (log unavailable)",
    ], [f.test for f in flakes]
    now = dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)
    report = markdown(flakes, "main", 30, 7, now)
    assert "| 2026-12-01 | 8 | yes |" in report, report
    assert "| 2026-12-02 | 7 | no |" in report, report
    assert as_json(flakes, 7, now)[0]["over_budget"] is True
    assert markdown([], "main", 30, 7, now).endswith("No test failed and then passed on the same commit.\n")
    print("self-test passed")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
