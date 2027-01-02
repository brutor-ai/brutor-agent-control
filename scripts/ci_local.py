#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Run the GitHub CI jobs of this repository on this machine, before a push.

    scripts/ci-local.sh [--list] [--event pull_request] [WORKFLOW[/JOB] ...] [options]

The jobs are read from .github/workflows/*.yml (no list is kept by hand), every matrix expanded
into its cells, and each cell is classified:

    act             a Linux job, run by `act` in the pinned runner image, natively on this
                    machine's architecture (a `-arm` runner, or an x86-64 runner whose steps
                    fetch nothing built for x86-64)
    emulated-amd64  a Linux x86-64 job whose steps fetch x86-64 binaries: run by `act` with
                    --container-architecture linux/amd64 (emulated, several times slower)
    native-macos    a macOS arm64 job: its steps run directly on this Mac, in a clone of the
                    tree of its own, with the job's environment; rustup is on its PATH as on
                    a GitHub-hosted runner (this Mac's, the toolchains in the tool cache), and
                    a default keychain of its own, unlocked, in its HOME (never this Mac's)
    gh-token        a job that checks out private repositories with BRUTOR_LICENSE_TOKEN: it
                    runs (as one of the above) only with --gh-token, which stands in for that
                    secret in those checkouts and nowhere else
    not-local       with the exact reason: a Windows or Intel macOS runner, a job that needs a
                    GitHub-only secret, the GitHub API, or nothing but GitHub-only steps

A step that needs what only GitHub has (the OIDC token: attestations, keyless signing,
federated cloud logins, trusted publishing; a push to a registry or a release; the GitHub API)
is skipped by name and every other step of its job runs. A step that reads the output of a
skipped step is skipped with it.

Jobs run in the order their `needs:` give, each cell on its own: the results and the outputs of
the jobs a job needs are passed to it, and the artifacts they upload are there for it to
download. `--parallel` bounds the jobs that run at once, `--heavy-parallel` the Rust builds,
image builds and Compose end-to-end runs among them.

Every log is written to <state>/<run>/<workflow>/<job>.log; the run ends with one table of
every cell (pass, reused, fail, skipped, not-local) and exits 1 when any cell failed.

A cell that passes is recorded (<state>/results/, scripts/ci_local_results.py) under the
fingerprint of everything that decides its outcome (cell_fingerprint). The next run reuses a
recorded PASS of an equal fingerprint (`REUSED  <cell> (PASS in <run>)`) and runs every other
cell, so a run cut short by an outage or Ctrl-C goes on, when started again, from where it
stopped. `--fresh` reuses nothing. A failed cell whose log shows a name that did not resolve is
marked `FAIL (network?)`: a label only, never a pass and never a retry.

Whatever ends a run (its end, Ctrl-C, SIGTERM, SIGHUP, an error), it removes every container,
network and volume that carries its id; what a run killed outright left, the next run removes
at its start, once the run's lock (RunLock) says it is over. `--remove-run ID` removes what a
run with no lock file left.

PyYAML is the one dependency: scripts/ci-local.sh installs it, by hash, into a virtual
environment of its own.
"""
import argparse
import base64
import copy
import datetime
import fcntl
import glob as _glob
import hashlib
import http.server
import json
import os
import platform
import pwd
import re
import shlex
import secrets as _secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from xml.etree import ElementTree

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ci_local_expr as ex  # noqa: E402
import ci_local_results as cr  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover - the wrapper installs it
    sys.exit("ci_local: PyYAML is missing; run scripts/ci-local.sh, which installs it by hash")

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
WORKFLOWS = ".github/workflows"

# ---------------------------------------------------------------------------
# The runner image (one place).
#
# catthehacker's act-24.04 image is Ubuntu 24.04 with the tools a GitHub-hosted runner's actions
# expect (Node for JavaScript actions, git, curl, jq, Python 3, the Docker CLI, sudo), published
# for linux/amd64 and linux/arm64 under one index. It is not the multi-gigabyte full runner
# image: a toolchain a job sets up (setup-python, setup-node, setup-dotnet, rust-toolchain)
# is installed by its action, as on GitHub. The dated tag is pinned by its index digest, so a
# run uses the same image until this line changes; both architectures come from that digest.
RUNNER_IMAGE = ("ghcr.io/catthehacker/ubuntu:act-24.04-20261111"
                "@sha256:19619a010b204f44c5340bff7d39b68551109fe6a56a53f75201ea91e05d4270")
# The labels of GitHub-hosted Linux runners the image stands in for.
LINUX_LABELS = ("ubuntu-24.04", "ubuntu-latest", "ubuntu-24.04-arm")

# owner/name of the repository the jobs run for: the GitHub repository of the `origin` remote
# (main() sets it), as github.repository gives it on GitHub.
REPOSITORY = "local/repository"


def repository_of(root):
    r = subprocess.run(["git", "remote", "get-url", "origin"], cwd=root, capture_output=True, text=True)
    m = re.search(r"github\.com[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", r.stdout.strip())
    return "%s/%s" % (m.group(1), m.group(2)) if m else "local/" + os.path.basename(os.path.abspath(root))

CLASSES = ("act", "native-macos", "emulated-amd64", "gh-token", "not-local")

# Secrets that --gh-token stands in for with the token of `gh auth token`, and only where a
# step checks out a repository with them (actions/checkout `with: token:`, and nothing else of
# the step reads them). Such a job is classed gh-token without the flag.
GH_STANDIN_SECRETS = ("BRUTOR_LICENSE_TOKEN",)

# ---------------------------------------------------------------------------
# What only GitHub has.

# Actions that obtain the GitHub OIDC token (directly, or for a federated login).
OIDC_ACTIONS = {
    "actions/attest-build-provenance": "attests build provenance (GitHub OIDC token, attestations API)",
    "actions/attest-sbom": "attests an SBOM (GitHub OIDC token, attestations API)",
    "actions/attest": "writes an attestation (GitHub OIDC token, attestations API)",
    "aws-actions/configure-aws-credentials": "federated AWS login (GitHub OIDC token)",
    "google-github-actions/auth": "federated Google Cloud login (GitHub OIDC token)",
    "azure/login": "federated Azure login (GitHub OIDC token)",
    "pypa/gh-action-pypi-publish": "PyPI trusted publishing (GitHub OIDC token)",
    "nuget/login": "NuGet trusted publishing (GitHub OIDC token)",
}
# Actions that write to GitHub or to a registry with GitHub's credentials.
PUBLISH_ACTIONS = {
    "docker/login-action": "logs in to a registry with GitHub credentials",
}
# Actions that would read the pull request's changed files through the GitHub API. The pull
# request of a run here is made up (number 1, from this branch to the base) and GitHub knows
# nothing of it, so such a step runs with `token: ''` and reads the change from git instead, the
# diff between the pull request's base and this commit, with or without --gh-token.
GIT_DIFF_ACTIONS = ("dorny/paths-filter",)
# Commands of a `run:` step that need GitHub: (pattern, reason, kind). kind "api" may run with
# --gh-token; the others never run here.
RUN_RULES = [
    (re.compile(r"\bcosign\s+(sign|sign-blob|attest|attest-blob)\b(?![^\n]*--key\b)"),
     "keyless cosign signing (GitHub OIDC token)", "oidc"),
    (re.compile(r"\bcosign\s+verify[\w-]*\b[^\n]*token\.actions\.githubusercontent\.com"),
     "verifies a keyless signature made with the GitHub OIDC token", "oidc"),
    (re.compile(r"ACTIONS_ID_TOKEN_REQUEST_(URL|TOKEN)"), "requests the GitHub OIDC token", "oidc"),
    (re.compile(r"\bnpm\s+publish\b"), "publishes to npm (trusted publishing, GitHub OIDC token)", "publish"),
    (re.compile(r"\bdotnet\s+nuget\s+push\b"), "publishes to NuGet", "publish"),
    (re.compile(r"\btwine\s+upload\b"), "publishes to PyPI", "publish"),
    (re.compile(r"\bdocker\s+(push|manifest\s+push)\b|\bdocker\s+buildx\s+imagetools\s+create\b"),
     "pushes to a container registry", "publish"),
    (re.compile(r"\bdocker\s+(?:buildx\s+)?(?:bake|build)\b[^\n]*(?:--push\b|type=registry|push=true)"),
     "builds and pushes to a container registry", "publish"),
    (re.compile(r"\bgh\s+release\s+(create|upload|edit|delete)\b"), "writes a GitHub release", "publish"),
    (re.compile(r"\bgh\s+api\b[^\n]*(-X|--method)\s*(POST|PUT|PATCH|DELETE)\b"), "writes through the GitHub API", "publish"),
    # The runner's own machine: its swap, and the SDKs a job deletes from its disk. A job
    # container here is not that machine (it cannot swapon), and its /opt/hostedtoolcache is act's
    # tool cache, one volume every job shares: deleting from it would take another job's tools.
    (re.compile(r"\bswap(?:on|off)\b|\bmkswap\b|\bci-runner-disk\.sh\s+(?:free|swap)\b"
                r"|\brm\s+-[a-zA-Z]*r[a-zA-Z]*\b[^\n]*(?:/opt/hostedtoolcache|/usr/share/dotnet|/usr/local/lib/android)"),
     "administers the GitHub runner's own machine (its swap, or the SDKs it deletes from its disk)", "runner"),
    # The workflow runs of this commit (ci-gate waits for them): they are on GitHub, never here,
    # and the token does not change that.
    (re.compile(r"\bgh\s+(?:api\b[^\n]*/actions/(?:workflows/[^\s/]+/)?runs\b|run\s+(?:list|view|watch)\b)"
                r"|\brelease/export/ci_gate\.py\b"),
     "reads this commit's workflow runs, which exist only on GitHub", "github"),
    (re.compile(r"\bgh\s+(api|pr|run|release|issue|workflow|repo|search)\b"), "reads the GitHub API", "api"),
]
# What makes a job heavy (a lower parallel limit): Rust builds, image builds, Compose runs.
HEAVY = [
    (re.compile(r"\bcargo\s+(build|test|nextest|clippy|run|bench|install|doc|llvm-cov)\b"), "Rust build"),
    (re.compile(r"\bdocker\s+(build|buildx\s+(build|bake))\b|docker/setup-buildx-action|docker/bake-action|docker/build-push-action"), "image build"),
    (re.compile(r"\bdocker[ -]compose\b|\bstart\.sh\b"), "Compose run"),
]
# Go's runtime under QEMU or Rosetta (lfstack.push), QEMU itself, and the .NET runtime under
# Rosetta (it ends in PAL_SEHException before the first test runs).
EMULATION_FAULT = re.compile(r"fatal error: lfstack\.push|qemu: uncaught target signal|qemu-x86_64: "
                             r"|terminate called after throwing an instance of 'PAL_SEHException'")
# Marks of a step that fetches or needs x86-64 binaries.
X86_ONLY = re.compile(
    r"linux[_-](x64|amd64|x86_64)\b|x86_64-(unknown-)?linux|[_-]amd64\.(deb|tar|tgz|zip|rpm)\b"
    r"|runner\.arch\s*==\s*'X64'|--platform[= ]linux/amd64")
# Actions the native macOS runner provides itself; any other action has no native runner.
NATIVE_ACTIONS = {"actions/checkout", "actions/setup-dotnet", "actions/setup-python", "actions/setup-node",
                  "actions/upload-artifact", "actions/download-artifact", "dtolnay/rust-toolchain",
                  "swatinem/rust-cache", "actions/cache"}
# Steps that set a job up but do none of its work: a job left with only these runs no check.
SETUP_ACTIONS = {"actions/checkout", "actions/setup-dotnet", "actions/setup-python", "actions/setup-node",
                 "actions/upload-artifact", "actions/download-artifact", "dtolnay/rust-toolchain",
                 "swatinem/rust-cache", "actions/cache", "docker/setup-buildx-action", "taiki-e/install-action"}

# A step that hands the Docker daemon a path of the job's tree (a bind mount, Compose): such a
# job gets its tree bound into the job container at the same path (act --bind) instead of copied.
DAEMON_PATHS = re.compile(r"\bdocker\s+(?:run|create|container\s+run)\b[^\n]*?\s(?:-v|--volume|--mount)[\s=]"
                          r"|\bdocker[ -]compose(?![\w.-])|\bcompose\s+(?:up|run|create)\b")
SCRIPT_REF = re.compile(r"(?<![\w$/.-])((?:\./)?[\w.-]+(?:/[\w.-]+)*\.(?:sh|bash))\b")
# Inside a script: the scripts and Python programs it runs, however it names their directory
# (`"$root/scripts/x.py"`, `$(dirname "$0")/x.sh`).
NESTED_REF = re.compile(r"([\w.-]+(?:/[\w.-]+)*\.(?:sh|bash|py))\b")
# A host port a step publishes: `docker run -p 6380:6379`, or a fixture script's `--port 6380`.
STEP_PORT = re.compile(r"(?:\s-p|--publish)[\s=](?:127\.0\.0\.1:)?(\d+):|--port[\s=](\d+)\b")
# A step, or a script it runs, that starts a Compose stack. A package's start script
# (deploy/compose/docker-start.sh) counts by its name too, wherever it is run from: a script
# runs it after a `cd` into a copy of the package, where its path cannot be followed
# (compose_start gives the names the tree has).
COMPOSE_START = re.compile(r"\bdocker[ -]compose\b[^\n]*\s(?:up|run|start|create)\b|(?<![\w-])start\.sh\b")
# Where the packages' start scripts are: a script of these folders that starts Compose.
PACKAGE_SCRIPTS = ("deploy/compose/*.sh", "deploy/compose/*/*.sh")
# A Python program that runs docker with a bind mount, or runs Compose (whose file binds paths
# relative to it): subprocess arguments as string literals.
DAEMON_PATHS_PY = re.compile(r"""["']docker["'][\s\S]*?["'](?:-v|--volume|--mount)["']"""
                             r"""|["']docker["']\s*,\s*["']compose["']""")
# A pytest run (`pytest ...`, `python -m pytest ...`) and its arguments: the files and directories
# it names are Python programs the step runs.
PYTEST_RUN = re.compile(r"(?<![\w.-])pytest(?![\w.=-])([^\n;&|)]*)")

SECRET_REF = re.compile(r"\bsecrets\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)|\bsecrets\s*\[\s*'([^']+)'\s*\]")
STEPS_REF = re.compile(r"\bsteps\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)")


# ---------------------------------------------------------------------------
# Reading the workflows.

def load_workflow(path):
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    # YAML 1.1 reads the key `on` as true.
    if True in doc and "on" not in doc:
        doc["on"] = doc.pop(True)
    return doc


def workflow_files(root=ROOT):
    d = os.path.join(root, WORKFLOWS)
    return sorted(n for n in os.listdir(d) if n.endswith((".yml", ".yaml")))


def triggers(doc):
    """{event: its filter mapping (or {})}."""
    on = doc.get("on")
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {e: {} for e in on}
    if isinstance(on, dict):
        return {e: (v or {}) for e, v in on.items()}
    return {}


def _filter_match(patterns, value):
    """GitHub's branch/tag/path filter with `!` negations: the last matching pattern decides."""
    ok = False
    for p in patterns:
        neg = p.startswith("!")
        if ex.glob_match(p[1:] if neg else p, value):
            ok = not neg
    return ok


def triggered(doc, event, ref, base_ref, changed=None):
    """(True, '') when the event starts the workflow, else (False, why)."""
    trig = triggers(doc)
    if event not in trig:
        return False, "not triggered by %s" % event
    f = trig[event]
    if event in ("pull_request", "pull_request_target"):
        branch = base_ref
    else:
        branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else None
    tag = ref[len("refs/tags/"):] if ref.startswith("refs/tags/") else None
    if event in ("push", "pull_request", "pull_request_target"):
        has_branch = "branches" in f or "branches-ignore" in f
        has_tag = "tags" in f or "tags-ignore" in f
        if tag is not None:
            if has_branch and not has_tag:
                return False, "%s filter names branches, not tag %s" % (event, tag)
            if "tags" in f and not _filter_match(f["tags"], tag):
                return False, "tag %s not in the %s tags filter" % (tag, event)
            if "tags-ignore" in f and _filter_match(f["tags-ignore"], tag):
                return False, "tag %s ignored by the %s filter" % (tag, event)
        elif branch is not None:
            if has_tag and not has_branch:
                return False, "%s filter names tags only" % event
            if "branches" in f and not _filter_match(f["branches"], branch):
                return False, "branch %s not in the %s branches filter" % (branch, event)
            if "branches-ignore" in f and _filter_match(f["branches-ignore"], branch):
                return False, "branch %s ignored by the %s filter" % (branch, event)
        if changed is not None and ("paths" in f or "paths-ignore" in f):
            if "paths" in f and not any(_filter_match(f["paths"], p) for p in changed):
                return False, "no changed path in the %s paths filter" % event
            if "paths-ignore" in f and all(_filter_match(f["paths-ignore"], p) for p in changed):
                return False, "every changed path ignored by the %s filter" % event
    return True, ""


def expand_matrix(matrix):
    """The cells of a static matrix, as GitHub expands it; None when it is an expression."""
    if matrix is None:
        return [None]
    if isinstance(matrix, str):
        return None
    base = {k: v for k, v in matrix.items() if k not in ("include", "exclude")}
    for k, v in base.items():
        if isinstance(v, str) and "${{" in v:
            return None
        if not isinstance(v, list):
            raise ValueError("matrix key %s is not a list" % k)
    combos = [{}]
    for k, values in base.items():
        combos = [dict(c, **{k: v}) for c in combos for v in values]
    if not base:
        combos = []
    for exc in matrix.get("exclude") or []:
        combos = [c for c in combos if not all(k in c and _matrix_eq(c[k], v) for k, v in exc.items())]
    originals = [dict(c) for c in combos]
    extra = []
    for inc in matrix.get("include") or []:
        added = False
        for c, orig in zip(combos, originals):
            if all(k not in orig or _matrix_eq(orig[k], v) for k, v in inc.items()):
                c.update(copy.deepcopy(inc))
                added = True
        if not added:
            extra.append(copy.deepcopy(inc))
    out = combos + extra
    return out or [None]


def _matrix_eq(a, b):
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return a == b
    return ex.loose_equal(a, b)


def cell_label(cell):
    if not cell:
        return ""
    parts = []
    for k, v in cell.items():
        if isinstance(v, dict):
            parts.append("%s=%s" % (k, ",".join("%s:%s" % (a, ex.to_string(b)) for a, b in v.items())))
        elif isinstance(v, list):
            parts.append("%s=[%s]" % (k, ",".join(ex.to_string(b) for b in v)))
        else:
            parts.append("%s=%s" % (k, ex.to_string(v)))
    return " ".join(parts)


def runner_platform(label):
    """(os, arch) of a GitHub-hosted runner label, or (None, None)."""
    if not isinstance(label, str):
        return None, None
    lab = label.lower()
    if lab.startswith("ubuntu-"):
        return "linux", "arm64" if lab.endswith("-arm") else "x64"
    if lab.startswith("macos-"):
        if lab.endswith("-intel") or lab.endswith("-large") or lab in ("macos-13", "macos-12"):
            return "macos", "x64"
        return "macos", "arm64"
    if lab.startswith("windows-"):
        return "windows", "arm64" if lab.endswith("-arm") else "x64"
    return None, None


def action_name(uses):
    """`owner/repo[/path]` of a step's `uses:` (lower case), or the local path / docker reference."""
    if not uses:
        return None
    if uses.startswith("./") or uses.startswith("docker://"):
        return uses
    return uses.split("@", 1)[0].lower()


def step_label(step, n):
    if step.get("name"):
        return str(step["name"])
    if step.get("uses"):
        return step["uses"].split("@", 1)[0]
    run = str(step.get("run", "")).strip().split("\n", 1)[0]
    return ("Run " + run)[:80] if run else "step %d" % n


def _text(v):
    """Every string of a value, joined (to search a step for references)."""
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        return "\n".join(_text(x) for x in v.values())
    if isinstance(v, list):
        return "\n".join(_text(x) for x in v)
    return "" if v is None else str(v)


def _code(run):
    return "\n".join(line for line in str(run or "").split("\n") if not line.lstrip().startswith("#"))


def step_needs_github(step, gh_token=False):
    """(reason, kind) when the step needs what only GitHub has, else None."""
    act = action_name(step.get("uses"))
    if act in OIDC_ACTIONS:
        return OIDC_ACTIONS[act], "oidc"
    if act in PUBLISH_ACTIONS:
        return PUBLISH_ACTIONS[act], "publish"
    w = step.get("with") or {}
    if act and act.startswith("docker/") and str(w.get("push", "")).strip().lower() in ("true", "${{ true }}"):
        return "pushes images to a registry", "publish"
    code = _joined(_code(step.get("run")))
    for rx, why, kind in RUN_RULES:
        if rx.search(code):
            if kind == "api" and gh_token:
                return None
            return why, kind
    return None


def secrets_of(v):
    names = set()
    for m in SECRET_REF.finditer(_text(v)):
        n = m.group(1) or m.group(2)
        if n.upper() != "GITHUB_TOKEN":
            names.add(n)
    return names


class Unit:
    """One job, or one matrix cell of a job."""

    def __init__(self, wf, wf_name, job_id, job, cell, cell_index):
        self.wf = wf                    # file name, e.g. sdk-python.yml
        self.wf_name = wf_name
        self.job_id = job_id            # the job's id (a called job: caller/called)
        self.job = job                  # the job mapping (a called job: the called workflow's job)
        self.cell = cell
        self.cell_index = cell_index
        self.name = job_id
        self.label = None               # the runner label
        self.cls = None
        self.reason = ""
        self.skipped_steps = []         # [(step index, step label, reason)]
        self.heavy = None               # the reason it is heavy, or None
        self.resources = set()          # what no other job may hold at once (job_resources)
        self.notes = []
        self.needs = []                 # job ids within the workflow
        self.trigger = (True, "")
        self.caller = None              # (caller job id, called workflow doc, with) for a called job
        self.bind = None                # why the tree is bound into the job container, or None
        self.arm_for_x86 = False        # an x86-64 runner's job, run on arm64 here
        self.standin_steps = []         # [(step index, label, what, [secret], kind)] for --gh-token
        self.wf_doc = None              # the workflow the job is written in

    @property
    def uid(self):
        base = "%s/%s" % (self.wf.rsplit(".", 1)[0], self.job_id)
        return base + ("[%s]" % cell_label(self.cell) if self.cell else "")

    @property
    def slug(self):
        s = self.job_id.replace("/", "--")
        if self.cell:
            s += "--" + re.sub(r"[^A-Za-z0-9._-]+", "_", cell_label(self.cell))
        return s

    def row(self):
        return {"workflow": self.wf, "job": self.job_id, "name": self.name, "cell": cell_label(self.cell),
                "runner": self.label or "", "class": self.cls, "reason": self.reason,
                "heavy": self.heavy or "", "skipped_steps": [s[1] + ": " + s[2] for s in self.skipped_steps],
                "needs": self.needs, "triggered": self.trigger[0], "trigger_reason": self.trigger[1],
                "notes": self.notes}


def _needs(job):
    n = job.get("needs") or []
    return [n] if isinstance(n, str) else list(n)


def _static_ctx(doc, cell, event_ctx, inputs=None):
    return {"github": event_ctx, "matrix": cell or {}, "strategy": {"fail-fast": True, "job-index": 0, "job-total": 1},
            "inputs": inputs or {}, "vars": {}, "env": dict(doc.get("env") or {}), "needs": {},
            "secrets": {}, "runner": {}, "job": {}, "steps": {}}


def _joined(code):
    """Shell text with its continued lines joined."""
    return re.sub(r"\\\n\s*", " ", code)


PYTEST_SKIP_DIRS = {"node_modules", "target", "__pycache__", "dist", "build"}


def pytest_files(code, bases, top):
    """The Python files the pytest runs in the shell text run: each file or directory named as an
    argument (relative to one of the bases, inside top), a directory's .py files at any depth.
    A run that names no path (pytest's own discovery) yields nothing."""
    out = []
    for m in PYTEST_RUN.finditer(_joined(code)):
        try:
            args = shlex.split(m.group(1), comments=False)
        except ValueError:
            args = m.group(1).split()
        for arg in args:
            if arg.startswith("-") or "$" in arg or "::" in arg:
                continue
            for base in bases:
                path = os.path.normpath(os.path.join(top, base, arg))
                if not path.startswith(top):
                    continue
                if os.path.isfile(path) and path.endswith(".py"):
                    out.append(path)
                    break
                if os.path.isdir(path):
                    for d, subdirs, files in os.walk(path):
                        subdirs[:] = sorted(x for x in subdirs if not x.startswith(".") and x not in PYTEST_SKIP_DIRS)
                        out.extend(os.path.join(d, f) for f in sorted(files) if f.endswith(".py"))
                    break
    return out


def _scripts_that(job, doc, root, sh_rx, py_rx):
    """Where the job's steps, or a script they run (two levels down: `"$root/scripts/x.py"` named
    in a script counts), or a Python file a pytest run of either names, match: (step label, None)
    or (None, script path); else None."""
    defaults = ((job.get("defaults") or {}).get("run") or {}).get("working-directory") or \
        ((doc.get("defaults") or {}).get("run") or {}).get("working-directory") or ""
    top = os.path.abspath(root)

    def tested(code, bases):
        if py_rx is None:
            return None
        for path in pytest_files(code, bases, top):
            found = matches(path, 0)
            if found:
                return found
        return None

    def matches(path, depth):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.endswith(".py"):
            return path if py_rx is not None and py_rx.search(text) else None
        if sh_rx.search(_joined(_code(text))):
            return path
        here = os.path.dirname(path)
        # A script's pytest runs: its own paths are relative to where it cds, the repository root
        # or its own directory.
        found = tested(_code(text), ("", os.path.relpath(here, top)))
        if found:
            return found
        if depth >= 2:
            return None
        for name in sorted(set(NESTED_REF.findall(_code(text)))):
            for cand in (os.path.join(top, name), os.path.join(here, name), os.path.join(here, os.path.basename(name))):
                cand = os.path.normpath(cand)
                if cand != path and cand.startswith(top) and os.path.isfile(cand):
                    found = matches(cand, depth + 1)
                    if found:
                        return found
                    break
        return None

    for st in job.get("steps") or []:
        code = _joined(_code(st.get("run")))
        if sh_rx.search(code):
            return step_label(st, 0), None
        wd = str(st.get("working-directory") or defaults)
        for m in SCRIPT_REF.finditer(code):
            for base in (wd, ""):
                path = os.path.normpath(os.path.join(root, base, m.group(1)))
                if path.startswith(top) and os.path.isfile(path):
                    found = matches(path, 0)
                    if found:
                        return None, os.path.relpath(found, root)
                    break
        found = tested(code, (wd, ""))
        if found:
            return None, os.path.relpath(found, root)
    return None


def daemon_paths(job, doc, root):
    """Why the job hands the Docker daemon paths of its tree (a step, or a script a step runs,
    bind-mounts or starts Compose), or None."""
    hit = _scripts_that(job, doc, root, DAEMON_PATHS, DAEMON_PATHS_PY)
    if hit is None:
        return None
    step, script = hit
    if step is not None:
        return "step %r passes the Docker daemon paths of the tree" % step
    return "%s passes the Docker daemon paths of the tree" % script


def job_resources(job, doc, root):
    """What two jobs cannot hold at once: the host ports the job's services publish, and those
    its steps publish (`docker run -p 6380:...`, a fixture's `--port 6380`), as "port:N"; and
    "compose" for a job that starts a Compose stack (a step, or a script a step runs): the
    packages' stacks use one project name, one network and the same host ports."""
    res = {"port:%d" % p for p in host_ports(job)}
    for st in job.get("steps") or []:
        for m in STEP_PORT.finditer(_joined(_code(st.get("run")))):
            res.add("port:%s" % (m.group(1) or m.group(2)))
    if root and _scripts_that(job, doc, root, compose_start(root), None):
        # The stack also publishes host ports (the database's 5432, ...), which a job's service
        # containers may publish too (Core Gateway's tests): those jobs cannot run together.
        res.add("compose")
        res |= {"port:%d" % p for p in package_stack_ports(root)}
    return res


_COMPOSE_START = {}


def package_start_scripts(root):
    """The names of the packages' start scripts: the scripts of deploy/compose (each edition's
    folder) whose own text starts Compose (`docker compose ... up`)."""
    names = set()
    for pattern in PACKAGE_SCRIPTS:
        for path in _glob.glob(os.path.join(root, pattern)):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if COMPOSE_START.search(_joined(_code(text))):
                names.add(os.path.basename(path))
    return sorted(names)


def compose_start(root):
    """COMPOSE_START, and a run of any of the packages' start scripts by its name."""
    key = os.path.abspath(root)
    if key not in _COMPOSE_START:
        alts = [COMPOSE_START.pattern] + [r"(?<![\w.-])%s\b" % re.escape(n) for n in package_start_scripts(root)]
        _COMPOSE_START[key] = re.compile("|".join(alts))
    return _COMPOSE_START[key]


# The Compose files of the packages' stacks (both editions, every override they ship).
PACKAGE_COMPOSE_FILES = ("deploy/compose/**/docker-compose*.yml",)
_COMPOSE_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")


def published_host_ports(entry):
    """The host ports one Compose `ports:` entry publishes: the short syntax
    ("[ip:][host:]container[/proto]", a variable taken at its default, `${DB_PORT:-5432}`) or the
    long one (`published:`); a variable with no default publishes nothing known."""
    if isinstance(entry, dict):
        spec = str(entry.get("published") or "")
        if not spec:
            return set()
        parts = [spec]
    else:
        spec = _COMPOSE_DEFAULT.sub(lambda m: m.group(1), str(entry)).split("/", 1)[0]
        if "$" in spec:
            return set()
        parts = spec.split(":")
        if len(parts) < 2:
            return set()        # a container port alone: an ephemeral host port
        parts = [parts[-2]]
    host = _COMPOSE_DEFAULT.sub(lambda m: m.group(1), parts[0])
    m = re.fullmatch(r"(\d+)(?:-(\d+))?", host)
    if not m:
        return set()
    lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
    return set(range(lo, hi + 1))


def package_stack_ports(root):
    """Every host port a service of the packages' Compose files publishes."""
    ports = set()
    for pattern in PACKAGE_COMPOSE_FILES:
        for path in sorted(_glob.glob(os.path.join(root, pattern), recursive=True)):
            try:
                with open(path, encoding="utf-8") as fh:
                    doc = yaml.safe_load(fh) or {}
            except (OSError, yaml.YAMLError):
                continue
            for svc in (doc.get("services") or {}).values():
                for entry in (svc or {}).get("ports") or []:
                    ports |= published_host_ports(entry)
    return ports


def standin_checkout(step, names):
    """True when every secret the step reads is one --gh-token stands in for, and the step is an
    actions/checkout of another repository that reads it as its `token` input and nowhere else."""
    if not names or not names <= set(GH_STANDIN_SECRETS):
        return False
    if action_name(step.get("uses")) != "actions/checkout":
        return False
    w = step.get("with") or {}
    if not w.get("repository") or not secrets_of(w.get("token")):
        return False
    rest = {k: v for k, v in step.items() if k != "with"}
    rest["with"] = {k: v for k, v in w.items() if k != "token"}
    return not secrets_of(rest)


def container_use(step):
    """What a step does with a secret it reads from its environment, in words."""
    code = _joined(_code(step.get("run")))
    if re.search(r"\bgit\s+config\s+--global\b", code):
        return "a git credential in the container's own ~/.gitconfig"
    if re.search(r"\bdocker\s+(?:buildx\s+)?(?:bake|build)\b", code):
        return "a Docker build secret"
    return "the environment of the step's commands"


def standin_in_container(step, names):
    """True when every secret the step reads is one --gh-token stands in for and the step reads it
    only from its `env:` (the value lives in the job container's processes: a git credential in
    the container's ~/.gitconfig, a BuildKit secret), never written into the step's script or an
    action's input."""
    if not names or not names <= set(GH_STANDIN_SECRETS) or step.get("uses"):
        return False
    rest = {k: v for k, v in step.items() if k != "env"}
    return not secrets_of(rest) and bool(secrets_of(step.get("env")))


def classify(unit, root=ROOT, gh_token=False, amd64=False):
    """Fill the unit's runner, class, reason, skipped steps and heaviness."""
    job = unit.job
    doc = unit.wf_doc
    ctx = _static_ctx(doc, unit.cell, unit.event_ctx, unit.inputs)
    try:
        unit.name = ex.to_string(ex.interpolate(str(job.get("name") or unit.job_id.rsplit("/", 1)[-1]), ctx))
    except ex.ExpressionError:
        unit.name = str(job.get("name") or unit.job_id)
    if unit.cell is None and unit.dynamic_matrix:
        unit.cls, unit.reason = "act", "matrix from an expression, expanded when its needs have run"
    runs_on = job.get("runs-on")
    try:
        ro = ex.interpolate_value(runs_on, ctx)
    except ex.ExpressionError:
        ro = runs_on
    if isinstance(ro, dict):
        ro = ro.get("labels") or ro.get("group")
    labels = ro if isinstance(ro, list) else [ro]
    label = next((x for x in labels if runner_platform(x)[0]), labels[0] if labels else None)
    unit.label = ex.to_string(label) if label is not None else ""
    os_, arch = runner_platform(label)

    text = _text(job)
    unit.bind = daemon_paths(job, doc, root) if root else None
    unit.resources = job_resources(job, doc, root)
    for rx, why in HEAVY:
        if rx.search(text):
            unit.heavy = why
            break

    def not_local(why):
        unit.cls, unit.reason = "not-local", why

    if "${{" in unit.label:
        return not_local("runs-on %s is known only when the job's needs have run" % unit.label)
    if os_ is None:
        if "self-hosted" in [str(x) for x in labels]:
            return not_local("self-hosted runner %s" % unit.label)
        return not_local("runner %r is not a GitHub-hosted runner label" % unit.label)
    if os_ == "windows":
        return not_local("Windows runner (%s): no Windows host here" % unit.label)
    if os_ == "macos" and arch == "x64":
        return not_local("Intel macOS runner (%s): this Mac is arm64" % unit.label)

    # The runner's own kernel: a job that sets AppArmor's restriction of unprivileged user
    # namespaces (the skill runner's sandbox tests and its self-test) needs a kernel with
    # AppArmor, which Docker's Linux VM here does not have; the job container is not the
    # runner's machine either (no sysctl, no network namespaces of its own).
    m = KERNEL_APPARMOR.search(_text([st for st in (job.get("steps") or []) if not chrome_sandbox_lift(job, st)]))
    if m and not docker_kernel_has_apparmor():
        return not_local("needs the runner's own kernel: it sets %s, and the Linux kernel of Docker here "
                         "has no AppArmor" % m.group(0))

    # Job-level needs of GitHub.
    job_secrets = secrets_of({k: v for k, v in job.items() if k not in ("steps",)}) | secrets_of(doc.get("env"))
    if job_secrets:
        return not_local("the job's environment needs the GitHub-only secret %s" % ", ".join(sorted(job_secrets)))

    steps = job.get("steps") or []
    skipped = {}
    skipped_ids = set()
    for i, st in enumerate(steps):
        lab = step_label(st, i + 1)
        need = step_needs_github(st, gh_token)
        sec = secrets_of(st)
        if sec and not need:        # a step skipped here reads no secret
            if standin_checkout(st, sec):
                repo = ex.to_string((st.get("with") or {}).get("repository"))
                unit.standin_steps.append((i, lab, "checkout of %s" % repo, sorted(sec), "checkout"))
            elif os_ != "macos" and standin_in_container(st, sec):
                unit.standin_steps.append((i, lab, "in the job container (%s)" % container_use(st), sorted(sec),
                                           "container"))
            else:
                std = sorted(sec & set(GH_STANDIN_SECRETS))
                return not_local("step %r needs the GitHub-only secret %s%s" % (
                    lab, ", ".join(sorted(sec)),
                    " where --gh-token does not stand in for it (a checkout, or a job container's "
                    "environment)" if std else ""))
        why = None
        if need:
            why = need[0]
        elif chrome_sandbox_lift(job, st):
            why = CHROME_SANDBOX_LIFT_WHY
        else:
            refs = set(STEPS_REF.findall(_text(st)))
            hit = sorted(refs & skipped_ids)
            if hit:
                why = "reads the output of skipped step %s" % ", ".join(hit)
        act_ = action_name(st.get("uses"))
        if why is None and os_ == "macos" and act_ and act_ not in NATIVE_ACTIONS:
            why = "action %s has no native macOS runner here" % act_
        if why:
            skipped[i] = (i, lab, why)
            if st.get("id"):
                skipped_ids.add(str(st["id"]))
    unit.skipped_steps = [skipped[i] for i in sorted(skipped)]
    # A step whose only effect is its outputs (paths-filter) is work only when a step that runs
    # reads them: ci-gate's filter feeds nothing but its GitHub-only wait.
    read_by_running = set()
    for i, st in enumerate(steps):
        if i not in skipped:
            read_by_running |= set(STEPS_REF.findall(_text(st)))
    working = [st for i, st in enumerate(steps) if i not in skipped
               and action_name(st.get("uses")) not in SETUP_ACTIONS
               and not (action_name(st.get("uses")) in GIT_DIFF_ACTIONS and str(st.get("id")) not in read_by_running)]
    if steps and not working and skipped:
        return not_local("every step that does the job's work needs GitHub: " + "; ".join(
            "%s (%s)" % (s[1], s[2]) for s in unit.skipped_steps))
    if job.get("environment"):
        unit.notes.append("deployment environment %s (its protection rules are GitHub's)" % ex.to_string(
            job["environment"] if not isinstance(job["environment"], dict) else job["environment"].get("name")))
    if "vars." in text:
        unit.notes.append("reads repository variables (vars.*): empty here")

    if unit.standin_steps:
        what = "; ".join("%s: %s (%s)" % (lab, w, ", ".join(n)) for _, lab, w, n, _ in unit.standin_steps)
        if not gh_token:
            unit.cls = "gh-token"
            unit.reason = "reads private repositories: %s; runs with --gh-token" % what
            return
        unit.notes.append("--gh-token stands in for %s" % what)
    if os_ == "macos":
        unit.cls = "native-macos"
        return
    m = X86_ONLY.search(text)
    if arch == "x64" and (amd64 or m):
        unit.cls = "emulated-amd64"
        unit.reason = "forced by --amd64" if amd64 and not m else "steps fetch or test x86-64 binaries (%s)" % m.group(0)
        return
    unit.cls = "act"
    if arch == "x64":
        unit.reason = "x86-64 runner, run on arm64"
        unit.arm_for_x86 = True


def discover(root=ROOT, event="pull_request", ref=None, base_ref="main", changed=None, gh_token=False,
             amd64=False, event_ctx=None):
    """Every unit of every workflow (a called workflow's jobs under their caller)."""
    units = []
    for wf in workflow_files(root):
        doc = load_workflow(os.path.join(root, WORKFLOWS, wf))
        trig = triggered(doc, event, ref or default_ref(event), base_ref, changed)
        for job_id, job in (doc.get("jobs") or {}).items():
            units += _units_of(root, wf, doc, job_id, job, trig, gh_token, amd64, event_ctx or {}, None, {})
    return units


def _units_of(root, wf, doc, job_id, job, trig, gh_token, amd64, event_ctx, caller, inputs):
    out = []
    uses = job.get("uses")
    if uses:
        if not uses.startswith("./"):
            u = Unit(wf, doc.get("name") or wf, job_id, job, None, 0)
            u.wf_doc, u.trigger, u.needs, u.event_ctx, u.inputs, u.dynamic_matrix = doc, trig, _needs(job), event_ctx, inputs, False
            u.cls, u.reason, u.label = "not-local", "calls a workflow of another repository (%s)" % uses, ""
            return [u]
        called_path = os.path.join(root, uses[2:].split("@", 1)[0])
        called = load_workflow(called_path)
        called_inputs = {}
        for k, spec in ((triggers(called).get("workflow_call") or {}).get("inputs") or {}).items():
            if isinstance(spec, dict) and "default" in spec:
                called_inputs[k] = spec["default"]
        for k, v in (job.get("with") or {}).items():
            called_inputs[k] = v
        for cj_id, cj in (called.get("jobs") or {}).items():
            for u in _units_of(root, wf, called, cj_id, cj, trig, gh_token, amd64, event_ctx,
                               (job_id, job), called_inputs):
                u.job_id = "%s/%s" % (job_id, u.job_id)
                u.needs = ["%s/%s" % (job_id, n) for n in u.needs] + (_needs(job) if not u.needs else [])
                u.caller = (job_id, uses, called_inputs)
                out.append(u)
        return out
    strategy = job.get("strategy") or {}
    cells = expand_matrix(strategy.get("matrix"))
    dynamic = cells is None
    if dynamic:
        cells = [None]
    for i, cell in enumerate(cells):
        u = Unit(wf, doc.get("name") or wf, job_id, job, cell, i)
        u.wf_doc, u.trigger, u.needs, u.event_ctx, u.inputs, u.dynamic_matrix = doc, trig, _needs(job), event_ctx, inputs, dynamic
        classify(u, root, gh_token, amd64)
        if dynamic and u.cls != "not-local":
            u.notes.append("matrix from an expression: its cells are known when its needs have run")
        out.append(u)
    return out


def default_ref(event):
    return "refs/pull/1/merge" if event.startswith("pull_request") else "refs/heads/main"


# ---------------------------------------------------------------------------
# Selecting.

def select(units, patterns):
    """The units a pattern names: WORKFLOW (file name with or without .yml), WORKFLOW/JOB, or
    WORKFLOW/JOB[CELL-TEXT] (a cell whose label contains the text)."""
    if not patterns:
        return list(units)
    chosen = []
    for p in patterns:
        m = re.fullmatch(r"([^/\[]+)(?:/([^\[]+))?(?:\[(.*)\])?", p)
        if not m:
            raise SystemExit("ci_local: cannot read the selection %r" % p)
        wf, job, cell = m.group(1), m.group(2), m.group(3)
        wf = wf if wf.endswith((".yml", ".yaml")) else wf + ".yml"
        hit = [u for u in units if u.wf == wf and (job is None or u.job_id == job or u.job_id.startswith(job + "/"))
               and (cell is None or cell in cell_label(u.cell))]
        if not hit:
            raise SystemExit("ci_local: no job matches %r (see --list)" % p)
        chosen += [u for u in hit if u not in chosen]
    return chosen


def with_needs(units, chosen):
    """The chosen units and, transitively, every unit of the jobs they need (in the same workflow)."""
    by_job = {}
    for u in units:
        by_job.setdefault((u.wf, u.job_id), []).append(u)
    out, todo = [], list(chosen)
    while todo:
        u = todo.pop()
        if u in out:
            continue
        out.append(u)
        for n in u.needs:
            todo += by_job.get((u.wf, n), [])
    order = {id(u): i for i, u in enumerate(units)}
    return sorted(out, key=lambda u: order[id(u)])


# ---------------------------------------------------------------------------
# The table.

def counts(units):
    c = {k: 0 for k in CLASSES}
    for u in units:
        c[u.cls] = c.get(u.cls, 0) + 1
    return c


def render_table(rows, headers):
    widths = [len(h) for h in headers]
    for r in rows:
        for i, v in enumerate(r):
            widths[i] = min(max(widths[i], len(v)), 70 if i == len(headers) - 1 else 48)
    line = lambda cells: "  ".join(c[:widths[i]].ljust(widths[i]) if i < len(cells) - 1 else c
                                   for i, c in enumerate(cells))
    return "\n".join([line(headers), line(["-" * w for w in widths])] + [line(r) for r in rows])


def list_table(units, event):
    rows = []
    for u in units:
        note = u.reason
        if not u.trigger[0]:
            note = "(%s) " % u.trigger[1] + note
        if u.skipped_steps and u.cls != "not-local":
            note += ("; " if note else "") + "skips: " + "; ".join("%s (%s)" % (s[1], s[2]) for s in u.skipped_steps)
        if u.bind and u.cls in ("act", "emulated-amd64"):
            note += ("; " if note else "") + "tree bound: " + u.bind
        if u.notes:
            note += ("; " if note else "") + "; ".join(u.notes)
        rows.append([u.wf.rsplit(".", 1)[0], u.job_id + ("[%s]" % cell_label(u.cell) if u.cell else ""),
                     u.label or "", u.cls, "heavy" if u.heavy else "",
                     "yes" if u.trigger[0] else "no", note.strip()])
    out = render_table(rows, ["WORKFLOW", "JOB", "RUNNER", "CLASS", "LOAD", "ON " + event.upper(), "NOTES"])
    c = counts(units)
    on = [u for u in units if u.trigger[0]]
    co = counts(on)
    out += "\n\n%d cells in %d workflows: %s" % (len(units), len({u.wf for u in units}),
                                                 ", ".join("%s %d" % (k, c[k]) for k in CLASSES))
    out += "\n%d cells run on %s: %s" % (len(on), event, ", ".join("%s %d" % (k, co[k]) for k in CLASSES))
    if c.get("emulated-amd64"):
        rs = rosetta_setting()
        out += "\nx86-64 emulation: Docker Desktop's Rosetta setting is %s (a run probes what emulates)" % (
            {True: "on", False: "off", None: "not found"}[rs])
    return out


# ---------------------------------------------------------------------------
# The run: the event, the source tree, the state directory.

def git(*args, cwd=ROOT, check=True):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.strip()))
    return r.stdout.strip()


def event_payload(event, sha, ref, base_ref, base_sha, head_ref, inputs=None):
    """The event a run gives its jobs: a pull request to main from this branch, a push, or a
    dispatch, with the fields the workflows read."""
    owner, name = REPOSITORY.split("/")
    repo = {"full_name": REPOSITORY, "name": name, "owner": {"login": owner}, "default_branch": "main",
            "private": True, "html_url": "https://github.com/" + REPOSITORY,
            "clone_url": "https://github.com/%s.git" % REPOSITORY}
    if event.startswith("pull_request"):
        return {"action": "synchronize", "number": 1, "repository": repo,
                "pull_request": {"number": 1, "draft": False, "state": "open", "merged": False,
                                 "head": {"ref": head_ref, "sha": sha, "repo": repo},
                                 "base": {"ref": base_ref, "sha": base_sha, "repo": repo},
                                 "labels": [], "title": "ci-local", "user": {"login": "ci-local"}},
                "sender": {"login": "ci-local"}}
    if event == "push":
        return {"ref": ref, "before": base_sha, "after": sha, "repository": repo, "created": False,
                "deleted": False, "forced": False, "head_commit": {"id": sha}, "sender": {"login": "ci-local"}}
    if event == "workflow_dispatch":
        return {"ref": ref, "inputs": inputs or {}, "repository": repo, "sender": {"login": "ci-local"}}
    return {"repository": repo, "sender": {"login": "ci-local"}}


def ref_name(ref):
    for p in ("refs/heads/", "refs/tags/", "refs/pull/", "refs/"):
        if ref.startswith(p):
            return ref[len(p):]
    return ref


def github_ctx(event, payload, sha, ref, base_ref, head_ref, workspace="", run_id="1", token=""):
    is_pr = event.startswith("pull_request")
    return {"event_name": event, "event": payload, "sha": sha, "ref": ref,
            "ref_name": ref_name(ref),
            "ref_type": "tag" if ref.startswith("refs/tags/") else "branch",
            "head_ref": head_ref if is_pr else "", "base_ref": base_ref if is_pr else "",
            "repository": REPOSITORY, "repository_owner": REPOSITORY.split("/")[0],
            "server_url": "https://github.com", "api_url": "https://api.github.com",
            "graphql_url": "https://api.github.com/graphql", "actor": "ci-local", "triggering_actor": "ci-local",
            "run_id": run_id, "run_number": "1", "run_attempt": "1", "retention_days": "90",
            "workspace": workspace, "token": token, "action": "", "job": "", "workflow": "",
            "event_path": "", "repositoryUrl": "git://github.com/%s.git" % REPOSITORY}


# ---------------------------------------------------------------------------
# The artifact service: one per run, for every job of it (act's and the native ones).
#
# It speaks the protocol of actions/upload-artifact and actions/download-artifact v4 and later:
# the Twirp ArtifactService (CreateArtifact, FinalizeArtifact, ListArtifacts,
# GetSignedArtifactURL, DeleteArtifact) and the block-blob upload of a signed URL. act's own
# artifact server refuses the fields upload-artifact v7 sends, and it cannot serve a job act
# does not run; this one stores each artifact as one file under <run>/artifacts/.


RUN_BACKEND_ID = "00000000-0000-4000-8000-00000000c10c"


class ArtifactStore:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.lock = threading.Lock()
        self.blocks = {}     # upload key -> {block id: bytes}
        self.next_id = 1

    def _meta_path(self, name):
        return os.path.join(self.dir, _safe(name) + ".json")

    def blob_path(self, name):
        return os.path.join(self.dir, _safe(name) + ".blob")

    def meta(self, name):
        try:
            with open(self._meta_path(name), encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None

    def all(self):
        out = []
        for n in sorted(os.listdir(self.dir)):
            if n.endswith(".json"):
                with open(os.path.join(self.dir, n), encoding="utf-8") as fh:
                    m = json.load(fh)
                if m.get("finalized"):
                    out.append(m)
        return out

    def create(self, name, mime, job):
        with self.lock:
            if (self.meta(name) or {}).get("finalized"):
                return None
            aid = self.next_id
            self.next_id += 1
            m = {"name": name, "id": aid, "mime": mime or "application/zip", "job": job,
                 "finalized": False, "created_at": _now_iso()}
            with open(self._meta_path(name), "w", encoding="utf-8") as fh:
                json.dump(m, fh)
            if os.path.exists(self.blob_path(name)):
                os.remove(self.blob_path(name))
            self.blocks[name] = {}
            return m

    def put_block(self, name, block_id, data):
        with self.lock:
            self.blocks.setdefault(name, {})[block_id] = data

    def commit(self, name, order):
        with self.lock:
            blocks = self.blocks.pop(name, {})
            with open(self.blob_path(name), "wb") as fh:
                for b in order:
                    fh.write(blocks[b])

    def put_whole(self, name, data):
        with open(self.blob_path(name), "wb") as fh:
            fh.write(data)

    def finalize(self, name, size, digest):
        with self.lock:
            m = self.meta(name)
            if m is None:
                return None
            m.update(finalized=True, size=int(size or os.path.getsize(self.blob_path(name))),
                     digest=digest or "sha256:" + _sha256_file(self.blob_path(name)))
            with open(self._meta_path(name), "w", encoding="utf-8") as fh:
                json.dump(m, fh)
            return m

    def delete(self, name):
        with self.lock:
            m = self.meta(name)
            for p in (self._meta_path(name), self.blob_path(name)):
                if os.path.exists(p):
                    os.remove(p)
            return m

    def adopt(self, meta, blob):
        """An artifact that a reused cell uploaded in an earlier run, copied into this run's store
        (the jobs that need the cell download it here). Its job id is marked as not this run's."""
        m = self.create(meta["name"], meta.get("mime"), "reused:%s" % (meta.get("job") or ""))
        if m is None:
            return None
        shutil.copyfile(blob, self.blob_path(meta["name"]))
        return self.finalize(meta["name"], meta.get("size"), meta.get("digest"))


def _safe(name):
    return re.sub(r"[^A-Za-z0-9._-]", lambda m: "%%%02X" % ord(m.group(0)), name)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class ArtifactServer:
    """A threaded HTTP server on 127.0.0.1 (containers reach it as host.docker.internal). Every
    path starts with a random key, so nothing else on the machine can use it by accident."""

    def __init__(self, store, log=None):
        self.store = store
        self.key = _secrets.token_hex(12)
        self.log = log
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                if server.log:
                    server.log("artifact service: " + fmt % args)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _send(self, code, body=b"", ctype="application/json", extra=None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _route(self):
                u = urllib.parse.urlsplit(self.path)
                parts = u.path.strip("/").split("/")
                if not parts or parts[0] != server.key:
                    self._send(404, b'{"msg":"not found"}')
                    return None, None, None
                return parts[1:], urllib.parse.parse_qs(u.query), u

            def do_POST(self):
                # The clients call the service at the origin of ACTIONS_RESULTS_URL (its path
                # dropped), with the runtime token this run issued as the bearer.
                parts = urllib.parse.urlsplit(self.path).path.strip("/").split("/")
                auth = self.headers.get("Authorization") or ""
                if not (auth.startswith("Bearer ") and auth.rsplit(".", 1)[-1] == server.key):
                    return self._send(401, b'{"code":"unauthenticated","msg":"not a token of this run"}')
                if parts[:2] != ["twirp", "github.actions.results.api.v1.ArtifactService"] or len(parts) != 3:
                    return self._send(404, b'{"code":"bad_route","msg":"no such method"}')
                try:
                    req = json.loads(self._body() or b"{}")
                except ValueError:
                    return self._send(400, b'{"code":"malformed","msg":"not JSON"}')
                base = "http://%s/%s" % (self.headers.get("Host"), server.key)   # the signed URLs
                out = server.twirp(parts[2], req, base)
                if out is None:
                    return self._send(404, b'{"code":"not_found","msg":"no such artifact"}')
                if isinstance(out, tuple):
                    return self._send(out[0], json.dumps(out[1]).encode())
                return self._send(200, json.dumps(out).encode())

            def do_PUT(self):
                parts, q, _ = self._route()
                if parts is None:
                    return
                if len(parts) != 2 or parts[0] != "blob":
                    return self._send(404)
                name = urllib.parse.unquote(parts[1])
                comp = (q.get("comp") or [""])[0]
                data = self._body()
                if comp == "block":
                    server.store.put_block(name, q["blockid"][0], data)
                elif comp == "blocklist":
                    root = ElementTree.fromstring(data)
                    order = [el.text for el in root if el.tag in ("Latest", "Committed", "Uncommitted")]
                    server.store.commit(name, order)
                else:
                    server.store.put_whole(name, data)
                self._send(201, b"", "application/octet-stream",
                           {"x-ms-request-server-encrypted": "false", "ETag": '"0x1"',
                            "Last-Modified": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())})

            def do_GET(self):
                parts, _, _ = self._route()
                if parts is None:
                    return
                if len(parts) != 2 or parts[0] != "download":
                    return self._send(404)
                name = urllib.parse.unquote(parts[1])
                m = server.store.meta(name)
                if not m or not m.get("finalized"):
                    return self._send(404)
                with open(server.store.blob_path(name), "rb") as fh:
                    body = fh.read()
                extra = {}
                if m["mime"] != "application/zip":
                    extra["Content-Disposition"] = "attachment; filename=\"%s\"" % name
                self._send(200, body, m["mime"], extra)

            do_HEAD = do_GET

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def url(self, host):
        return "http://%s:%d/" % (host, self.port)

    def token(self, job_backend_id):
        return runtime_token(job_backend_id, self.key)

    def twirp(self, method, req, base):
        st = self.store
        if method == "CreateArtifact":
            m = st.create(req.get("name", ""), req.get("mime_type") or req.get("mimeType"), req.get("workflow_job_run_backend_id"))
            if m is None:
                return (409, {"code": "already_exists", "msg": "an artifact with this name exists in this run"})
            return {"ok": True, "signed_upload_url": "%s/blob/%s?sig=local" % (base, urllib.parse.quote(m["name"], safe=""))}
        if method == "FinalizeArtifact":
            m = st.finalize(req.get("name", ""), req.get("size"), req.get("hash"))
            return None if m is None else {"ok": True, "artifact_id": str(m["id"])}
        if method == "ListArtifacts":
            name = (req.get("name_filter") or req.get("nameFilter"))
            idf = req.get("id_filter") or req.get("idFilter")
            arts = []
            for m in st.all():
                if name is not None and m["name"] != name:
                    continue
                if idf is not None and str(m["id"]) != str(idf):
                    continue
                arts.append({"workflow_run_backend_id": RUN_BACKEND_ID, "workflow_job_run_backend_id": m["job"] or "",
                             "database_id": str(m["id"]), "name": m["name"], "size": str(m["size"]),
                             "created_at": m["created_at"], "digest": m.get("digest", "")})
            return {"artifacts": arts}
        if method == "GetSignedArtifactURL":
            m = st.meta(req.get("name", ""))
            if not m or not m.get("finalized"):
                return None
            return {"signed_url": "%s/download/%s?sig=local" % (base, urllib.parse.quote(m["name"], safe=""))}
        if method == "DeleteArtifact":
            m = st.delete(req.get("name", ""))
            return None if m is None else {"ok": True, "artifact_id": str(m["id"])}
        return (404, {"code": "bad_route", "msg": "no method %s" % method})


def runtime_token(job_backend_id, key):
    """The ACTIONS_RUNTIME_TOKEN the artifact clients read their run and job ids from: a JWT
    they decode without checking its signature; the service accepts a token whose signature
    part is its own random key."""
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    claims = {"scp": "Actions.Results:%s:%s" % (RUN_BACKEND_ID, job_backend_id), "iss": "ci-local",
              "exp": int(time.time()) + 86400 * 7}
    return "%s.%s.%s" % (enc({"alg": "none", "typ": "JWT"}), enc(claims), key)


# ---------------------------------------------------------------------------
# One unit as a workflow of its own: the job alone, its matrix one cell, its runner a label the
# run maps, the results and outputs of its needs written in, the steps only GitHub can run
# replaced by a line that says so, and a last step that reports the job's outputs.

NEEDS_REF = re.compile(r"\bneeds\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\.\s*(result|outputs)"
                       r"(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\s*\[\s*'([^']+)'\s*\])?")
OUTPUT_MARK = "ci-local-output"


def _lit(v):
    return "'%s'" % ex.to_string(v).replace("'", "''")


def substitute_needs(value, needs_ctx, inputs=None):
    """Every needs.<job>.result / needs.<job>.outputs.<name> (and inputs.<name> for a called
    job) inside ${{ }} replaced by its value as a literal."""
    def expr(m):
        body = m.group(1).strip()

        def need(n):
            job = needs_ctx.get(n.group(1)) or {}
            if n.group(2) == "result":
                return _lit(job.get("result", ""))
            name = n.group(3) or n.group(4)
            if name is None:
                return _lit(json.dumps(job.get("outputs", {})))
            return _lit((job.get("outputs") or {}).get(name, ""))
        body = NEEDS_REF.sub(need, body)
        if inputs is not None:
            body = re.sub(r"\binputs\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)",
                          lambda n: _lit(inputs.get(n.group(1), "")) if not isinstance(inputs.get(n.group(1)), (dict, list))
                          else _lit(json.dumps(inputs.get(n.group(1)))), body)
        return "${{ %s }}" % body
    if isinstance(value, str):
        return ex.EMBED.sub(expr, value)
    if isinstance(value, list):
        return [substitute_needs(v, needs_ctx, inputs) for v in value]
    if isinstance(value, dict):
        return {k: substitute_needs(v, needs_ctx, inputs) for k, v in value.items()}
    return value


def derived_workflow(unit, needs_ctx, event, token, index, platform_label):
    """(workflow mapping, job id) of the unit as a workflow of its own."""
    doc = unit.wf_doc
    job = copy.deepcopy(unit.job)
    inputs = None
    if unit.caller:
        inputs = {}
        for k, v in unit.caller[2].items():
            try:
                inputs[k] = ex.interpolate_value(substitute_needs(v, needs_ctx), {"github": unit.event_ctx, "needs": {},
                                                                                  "inputs": {}, "vars": {}, "matrix": {}})
            except ex.ExpressionError:
                inputs[k] = v
    job = substitute_needs(job, needs_ctx, inputs)
    job.pop("needs", None)
    job.pop("if", None)              # evaluated by the scheduler
    job.pop("environment", None)     # a GitHub deployment environment
    job.pop("concurrency", None)
    job["runs-on"] = platform_label
    if unit.cell is not None:
        job["strategy"] = {"fail-fast": False, "matrix": {"include": [copy.deepcopy(unit.cell)]}}
    else:
        job.pop("strategy", None)
    steps = job.get("steps") or []
    for i, _lab, _what, _names, kind in unit.standin_steps:
        if kind == "checkout":
            # The token stays in memory: actions/checkout would write it into the clone's git config.
            steps[i].setdefault("with", {})["persist-credentials"] = False
    for st in steps:
        strip_gha_cache(st)
    for i, st in enumerate(steps):
        if action_name(st.get("uses")) in GIT_DIFF_ACTIONS:
            # The made-up pull request is not on GitHub: the change comes from git.
            st.setdefault("with", {})["token"] = ""
    for i, lab, why in unit.skipped_steps:
        steps[i] = {"name": "%s [ci-local: skipped]" % lab, "shell": "bash", "working-directory": "/",
                    "run": "echo %s" % _sh_quote("ci-local: step %r skipped here: %s" % (lab, why))}
    # act's tool cache is one Docker volume for every job (act-toolcache), and what a job
    # pip-installs into the Python setup-python put there stays for the next jobs, and is shared
    # with the ones running at once (a later job's `pip freeze` lists another's packages). On
    # GitHub each job's runner is new: after each setup-python, the job's steps get a Python
    # environment of their own, made from that interpreter, with nothing installed but pip.
    for i in reversed(range(len(steps))):
        if action_name(steps[i].get("uses")) == "actions/setup-python" and i not in {s[0] for s in unit.skipped_steps}:
            own = dict(PYTHON_ENV_STEP, run=PYTHON_ENV_STEP["run"] % {"n": i})
            if "if" in steps[i]:
                own["if"] = steps[i]["if"]
            steps.insert(i + 1, own)
    # act labels a service container with nothing of ours (it takes no --container-options for
    # them): the service's own options carry the run's and the job's labels, so that the run's
    # end, the next run's start and a port's holder know it as this job's.
    for svc in (job.get("services") or {}).values():
        if isinstance(svc, dict):
            svc["options"] = ("%s --label %s=%s --label %s=%s" % (
                svc.get("options") or "", RUN_LABEL, token, JOB_LABEL, "%s-%d" % (token, index))).strip()
    services = sorted(set(SERVICE_ID_REF.findall(_text(steps))) & set((job.get("services") or {}).keys()))
    if services:
        # act leaves job.services.<id>.id empty: the first step finds each service's container
        # (on the job's network, by its service name as alias) and the references read it.
        names = {svc: "CI_LOCAL_SERVICE_ID_%d" % n for n, svc in enumerate(services)}
        steps = substitute_service_ids(steps, names)
        steps.insert(0, service_ids_step(token, index, names))
    if RUST_USE.search(_text(unit.job.get("steps"))):
        steps.insert(0, RUSTUP_STEP)
    outputs = job.get("outputs") or {}
    if outputs:
        env = {}
        lines = []
        for n, (k, v) in enumerate(sorted(outputs.items())):
            env["CI_LOCAL_OUT_%d" % n] = v
            lines.append("printf '%s %s %%s\\n' \"$(printf '%%s' \"$CI_LOCAL_OUT_%d\" | base64 | tr -d '\\n')\""
                         % (OUTPUT_MARK, k, n))
        steps.append({"name": "ci-local: the job's outputs", "if": "always()", "shell": "bash",
                      "working-directory": "/", "env": env, "run": "\n".join(lines)})
    job["steps"] = steps
    out = {"name": "cilocal-%s-%d %s" % (token, index, doc.get("name") or unit.wf), "on": {event: {}}}
    for k in ("env", "defaults", "permissions"):
        if k in doc:
            out[k] = substitute_needs(copy.deepcopy(doc[k]), needs_ctx, inputs)
    jid = re.sub(r"[^A-Za-z0-9_-]", "_", unit.job_id.rsplit("/", 1)[-1])
    out["jobs"] = {jid: job}
    return out, jid


PYTHON_ENV_STEP = {
    "name": "ci-local: a Python environment of this job's own, as a new runner's Python has",
    "shell": "bash", "working-directory": "/",
    "run": "\n".join([
        "set -euo pipefail",
        'venv="$RUNNER_TEMP/ci-local-python-%(n)d"',
        'python -m venv "$venv"',
        'echo "$venv/bin" >> "$GITHUB_PATH"',
        'echo "VIRTUAL_ENV=$venv" >> "$GITHUB_ENV"',
    ]),
}


KERNEL_APPARMOR = re.compile(r"kernel\.apparmor_restrict_unprivileged_userns")
_KERNEL_APPARMOR = []

# Chrome's sandbox. On a GitHub-hosted Ubuntu 24.04 runner a job that starts Playwright's Chromium
# as the runner's user lifts AppArmor's restriction of unprivileged user namespaces, so that Chrome
# can use its sandbox. The job container here runs as root, where Chrome refuses its sandbox and
# the job's scripts start it with --no-sandbox (perf/lighthouse.mjs in user-portal): the lift
# changes nothing the job needs, so that step is skipped and the job still runs here. A job that
# needs the namespaces for its own code (the skill runner's sandbox tests) installs no browser and
# stays where the runner's kernel is.
CHROME_INSTALL = re.compile(r"\bplaywright\s+install\b[^\n]*\bchromium\b")
CHROME_SANDBOX_LIFT = re.compile(r"\Asudo\s+sysctl\s+-w\s+kernel\.apparmor_restrict_unprivileged_userns=0\Z")
CHROME_SANDBOX_LIFT_WHY = ("lets Chrome use its sandbox on the runner's own kernel; the job container here "
                           "runs as root, where the job starts Chrome with --no-sandbox")


def chrome_sandbox_lift(job, step):
    """True for a step that only lifts AppArmor's user namespace restriction, in a job that installs
    Playwright's Chromium."""
    code = _joined(_code(step.get("run"))).strip()
    return bool(CHROME_SANDBOX_LIFT.match(code)) and any(
        CHROME_INSTALL.search(_joined(_code(st.get("run")))) for st in (job.get("steps") or []))


def docker_kernel_has_apparmor():
    """True when the Linux kernel Docker runs on restricts user namespaces through AppArmor (as a
    GitHub-hosted Ubuntu 24.04 runner's does); probed once."""
    if not _KERNEL_APPARMOR:
        r = docker("run", "--rm", "--memory", "64m", "--entrypoint", "test", RUNNER_IMAGE,
                   "-e", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        _KERNEL_APPARMOR.append(r.returncode == 0)
    return _KERNEL_APPARMOR[0]


# A GitHub-hosted Ubuntu runner has rustup (with a stable toolchain) installed; the runner image
# does not. A job that runs rustup, cargo or rustc gets it as a first step of its own, in its job
# container: rustup-init of a pinned release, checked against its sha256 (static.rust-lang.org,
# where the runner image takes it from), then the job's own steps install what they pin.
RUSTUP_VERSION = "1.29.3"
RUSTUP_SHA256 = {
    "aarch64": "9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282",
    "x86_64": "b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55",
}
RUST_USE = re.compile(r"\b(rustup|cargo|rustc)\b")
RUSTUP_STEP = {
    "name": "ci-local: rustup, as a GitHub-hosted runner has it",
    "shell": "bash", "working-directory": "/",
    "run": "\n".join([
        "set -euo pipefail",
        "if command -v rustup >/dev/null; then exit 0; fi",
        "arch=$(uname -m)",
        "case \"$arch\" in aarch64) sha=%s ;; x86_64) sha=%s ;; *) echo \"no rustup for $arch\"; exit 1 ;; esac"
        % (RUSTUP_SHA256["aarch64"], RUSTUP_SHA256["x86_64"]),
        "curl -fsSL --proto '=https' --tlsv1.2 -o /tmp/rustup-init "
        "\"https://static.rust-lang.org/rustup/archive/%s/$arch-unknown-linux-gnu/rustup-init\"" % RUSTUP_VERSION,
        "echo \"$sha  /tmp/rustup-init\" | sha256sum -c -",
        "chmod +x /tmp/rustup-init",
        "/tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain stable",
        "rm -f /tmp/rustup-init",
        "echo \"$HOME/.cargo/bin\" >> \"$GITHUB_PATH\"",
    ]),
}


def _sh_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def dump_workflow(doc, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(doc, fh, sort_keys=False, width=10000, allow_unicode=True)


def parse_outputs(lines):
    out = {}
    for line in lines:
        i = line.find(OUTPUT_MARK + " ")
        if i < 0:
            continue
        parts = line[i:].strip().split(" ", 2)
        if len(parts) == 3:
            try:
                out[parts[1]] = base64.b64decode(parts[2]).decode("utf-8")
            except ValueError:
                pass
        elif len(parts) == 2:
            out[parts[1]] = ""
    return out


# ---------------------------------------------------------------------------
# Docker: the image, and the objects a run made.

def docker(*args, check=False, capture=True):
    # A session of its own: the terminal's Ctrl-C reaches ci-local, which ends the run in order,
    # and never a `docker rm` of that clean-up half-way.
    return subprocess.run(["docker", *args], capture_output=capture, text=True, check=check, start_new_session=True)


def ensure_image(platform, log):
    r = docker("image", "inspect", "--platform", platform, RUNNER_IMAGE)
    if r.returncode == 0:
        return
    log("pulling the runner image for %s (once; it is kept for the next runs)" % platform)
    r = docker("pull", "--platform", platform, RUNNER_IMAGE, capture=False)
    if r.returncode != 0:
        raise RuntimeError("docker pull %s failed" % RUNNER_IMAGE)


def sweep(prefix, label_value, compose_root, log):
    """Remove the containers, networks and volumes of this run: act's (named act-<prefix>...,
    or labelled with the run), and the Compose projects a job started from this run's tree. At
    the run's level (label_value given) also those named <prefix>..., ci-local's own names."""
    removed = []
    names = set()
    prefixes = ("act-" + prefix, prefix) if label_value else ("act-" + prefix,)

    def named(lines):
        return [l for l in lines if l.startswith(prefixes)]
    for p in prefixes:
        r = docker("ps", "-a", "--format", "{{.ID}} {{.Names}}", "--filter", "name=" + p)
        names |= {l.split()[0] for l in r.stdout.splitlines() if len(l.split()) == 2 and l.split()[1].startswith(p)}
    if label_value:
        r = docker("ps", "-a", "-q", "--filter", "label=brutor.ci-local.run=" + label_value)
        names |= set(r.stdout.split())
    projects = set()
    if compose_root:
        r = docker("ps", "-a", "--format", '{{.ID}} {{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.project.working_dir"}}')
        for l in r.stdout.splitlines():
            p = l.split(" ", 2)
            if len(p) == 3 and (p[2] == compose_root or p[2].startswith(compose_root.rstrip("/") + "/")):
                names.add(p[0])
                projects.add(p[1])
    if names:
        docker("rm", "-f", "-v", *sorted(names))
        removed.append("%d containers" % len(names))
    nets = named(docker("network", "ls", "--format", "{{.Name}}").stdout.split())
    if label_value:     # the end of the run: what its jobs' sockets labelled, and its own volumes
        nets += docker("network", "ls", "--format", "{{.Name}}", "--filter", "label=brutor.ci-local.run=" + label_value).stdout.split()
    for p in projects:
        nets += docker("network", "ls", "--format", "{{.Name}}", "--filter", "label=com.docker.compose.project=" + p).stdout.split()
    nets = sorted(set(nets))
    if nets:
        docker("network", "rm", *nets)
        removed.append("%d networks" % len(nets))
    vols = named(docker("volume", "ls", "--format", "{{.Name}}").stdout.split())
    if label_value:
        vols += docker("volume", "ls", "-q", "--filter", "label=brutor.ci-local.run=" + label_value).stdout.split()
    for p in projects:
        vols += docker("volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + p).stdout.split()
    vols = sorted(set(vols))
    if vols:
        docker("volume", "rm", "-f", *vols)
        removed.append("%d volumes" % len(vols))
    if removed and log:
        log("removed " + ", ".join(removed))
    return removed


# ---------------------------------------------------------------------------
# A run's lock, and what an earlier run left. Every object a run makes on the Docker daemon
# carries its id: ci-local's own by the label brutor.ci-local.run=<id> and the name
# cilocal-<id>-..., act's by the name act-cilocal-<id>-... (act labels neither its networks nor
# its service containers). While its process lives, a run holds a lock (flock) on the file
# <id>.lock of RUNS_DIR, one folder for every checkout, since they share one Docker daemon; the
# kernel releases it when the process ends, however it ends. A run removes everything of its own
# at its end, Ctrl-C included; what a run killed outright left, the next run removes at its start,
# once that run's lock is free. A run id with objects and no lock file (a run of a ci-local before
# the lock, or one whose file was deleted) is never guessed to be over: it is reported, and
# `--remove-run <id>` removes it.

RUNS_DIR = os.environ.get("CI_LOCAL_RUNS_DIR") or os.path.join(os.path.expanduser("~"), ".cache", "brutor-ci-local", "runs")
RUN_NAME = re.compile(r"^(?:act-)?cilocal-([0-9a-f]{6})-")
RUN_ID = re.compile(r"^[0-9a-f]{6}$")


class RunLock:
    """The lock a live run holds on RUNS_DIR/<id>.lock (its id, its pid and its folder inside)."""

    def __init__(self, token, fh, path):
        self.token, self.fh, self.path = token, fh, path

    @classmethod
    def take(cls, runs_dir=None):
        """A new run id, not in use on the Docker daemon, with its lock held."""
        runs_dir = runs_dir or RUNS_DIR
        os.makedirs(runs_dir, exist_ok=True)
        on_daemon = run_ids_on_daemon()
        for _ in range(100):
            token = _secrets.token_hex(3)
            if token in on_daemon:
                continue
            path = os.path.join(runs_dir, token + ".lock")
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                continue
            fh = os.fdopen(fd, "w")
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)      # the file is new: nobody holds it
            return cls(token, fh, path)
        raise RuntimeError("no free run id in %s" % runs_dir)

    def describe(self, run_dir):
        self.fh.seek(0)
        self.fh.truncate()
        json.dump({"pid": os.getpid(), "dir": run_dir, "started": int(time.time())}, self.fh)
        self.fh.flush()

    def release(self):
        """The end of the run: its lock file goes when nothing of the run is left on the daemon;
        else it stays, free, and the next run removes what is left."""
        if self.token not in run_ids_on_daemon():
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
        self.fh.close()


def run_state(token, runs_dir=None):
    """("live", info) while the run's process holds its lock; ("over", info) when its lock file is
    there and free; ("unknown", {}) when there is no lock file."""
    path = os.path.join(runs_dir or RUNS_DIR, token + ".lock")
    try:
        fh = open(path, "r+")
    except FileNotFoundError:
        return "unknown", {}
    with fh:
        try:
            info = json.loads(fh.read() or "{}")
        except ValueError:
            info = {}
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return "live", info
        fcntl.flock(fh, fcntl.LOCK_UN)
        return "over", info


def run_ids_on_daemon():
    """{run id: [object names]} of every container, network and volume of a ci-local run on the
    Docker daemon: by the run label, or by the name ci-local or act gives it."""
    found = {}
    for args, name in ((("ps", "-a"), "{{.Names}}"), (("network", "ls"), "{{.Name}}"), (("volume", "ls"), "{{.Name}}")):
        r = docker(*args, "--format", '%s\t{{.Label "%s"}}' % (name, RUN_LABEL))
        for line in r.stdout.splitlines():
            obj, _, label = line.partition("\t")
            m = RUN_NAME.match(obj)
            for token in {label.strip() if RUN_ID.match(label.strip()) else None, m.group(1) if m else None} - {None}:
                found.setdefault(token, []).append(obj)
    return found


def remove_run(token, run_dir, log):
    """Remove every container, network and volume of the run `token`: its label, its names."""
    return sweep("cilocal-%s-" % token, token, run_dir, log)


def remove_leftovers(own, log, runs_dir=None):
    """At a run's start: remove what earlier runs that are over left, and say what; name what a
    live run holds, and what a run with no lock file left. Returns {id: "removed"|"live"|"unknown"}."""
    out = {}
    for token, names in sorted(run_ids_on_daemon().items()):
        if token == own:
            continue
        state, info = run_state(token, runs_dir)
        some = ", ".join(sorted(names)[:4]) + (", ..." if len(names) > 4 else "")
        if state == "live":
            log("leftovers: run %s is still running (pid %s): its %d objects are left (%s)" % (
                token, info.get("pid", "?"), len(names), some))
        elif state == "over":
            removed = remove_run(token, info.get("dir"), None)
            log("leftovers: run %s is over; removed %s (%s)" % (token, ", ".join(removed) or "nothing", some))
            if token not in run_ids_on_daemon():     # else the next run tries again
                try:
                    os.unlink(os.path.join(runs_dir or RUNS_DIR, token + ".lock"))
                except FileNotFoundError:
                    pass
        else:
            log("leftovers: run %s has %d objects and no lock file, so whether it still runs is not known: "
                "left (%s); when it is not running, `scripts/ci-local.sh --remove-run %s` removes them" % (
                    token, len(names), some, token))
        out[token] = state if state != "over" else "removed"
    return out


# ---------------------------------------------------------------------------
# What a job creates on the Docker daemon. A job's steps reach the daemon through a socket of
# their own (scripts/ci_local_docker_proxy.py), which labels every container, network and volume
# they create with the job; when the job ends, pass or fail, they are removed. A step's
# `docker run --name pg`, Compose, a buildx builder, a test's containers: none outlives its job
# to hold a host port that the next job waits for.

JOB_LABEL = "brutor.ci-local.job"
RUN_LABEL = "brutor.ci-local.run"
PROXY_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci_local_docker_proxy.py")


def mac_docker_socket():
    """The path of the Docker daemon's socket this Mac's CLI uses (its current context)."""
    host = os.environ.get("DOCKER_HOST") or docker(
        "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").stdout.strip()
    if not host.startswith("unix://"):
        raise RuntimeError("the Docker daemon is not on a Unix socket here (%s)" % (host or "no context"))
    return host[len("unix://"):]


def _created_at(stamp):
    """Seconds since the epoch of Docker's CreatedAt (RFC 3339, nanoseconds and zone allowed)."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)$", stamp.strip())
    if not m:
        return None
    import calendar
    t = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
    z = m.group(7)
    if z != "Z":
        sign = 1 if z[0] == "+" else -1
        t -= sign * (int(z[1:3]) * 3600 + int(z[4:6]) * 60)
    return t


def sweep_job(job_label, since, log):
    """Remove what the job created: its labelled containers (with their anonymous volumes), the
    named volumes those containers made by mounting them (created after the job started), its
    labelled networks and volumes. Returns what was removed."""
    removed = []
    ids = docker("ps", "-aq", "--filter", "label=%s=%s" % (JOB_LABEL, job_label)).stdout.split()
    implicit = set()
    if ids:
        r = docker("inspect", "-f", '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}', *ids)
        implicit = set(r.stdout.split())
        docker("rm", "-f", "-v", *ids)
        removed.append("%d containers" % len(ids))
    nets = docker("network", "ls", "-q", "--filter", "label=%s=%s" % (JOB_LABEL, job_label)).stdout.split()
    if nets:
        docker("network", "rm", *nets)
        removed.append("%d networks" % len(nets))
    vols = set(docker("volume", "ls", "-q", "--filter", "label=%s=%s" % (JOB_LABEL, job_label)).stdout.split())
    for v in sorted(implicit - vols):
        r = docker("volume", "inspect", "-f", "{{.CreatedAt}}", v)
        t = _created_at(r.stdout) if r.returncode == 0 else None
        if t is not None and t >= since - 1:     # made by the job's container; never an older one
            vols.add(v)
    if vols:
        docker("volume", "rm", "-f", *sorted(vols))
        removed.append("%d volumes" % len(vols))
    if removed and log:
        log("removed what the job created on the Docker daemon: " + ", ".join(removed))
    return removed


DNS_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci_local_dns.py")
# The linker of an x86-64 runner's job run on arm64: rustc's own LLD, as on x86_64-unknown-linux-gnu
# (scripts/ci_local_link_lld.sh says why).
LINK_LLD_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci_local_link_lld.sh")
LINK_LLD_IN_CONTAINER = "/ci-local/link-lld"


def arm_for_x86_args(u):
    """(container options, act arguments) for a job GitHub runs on x86-64 and this machine on
    arm64: Cargo links with rust-lld, as rustc does by default on x86_64-unknown-linux-gnu, not
    with the GNU ld aarch64-unknown-linux-gnu uses (three times the memory per link)."""
    if not u.arm_for_x86:
        return "", []
    return (" -v %s:%s:ro" % (LINK_LLD_SCRIPT, LINK_LLD_IN_CONTAINER),
            ["--env", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=" + LINK_LLD_IN_CONTAINER])


def dns_address(token):
    """A loopback address of the run's own (127.53.x.y), so that two runs never share one."""
    h = hashlib.sha256(token.encode()).digest()
    return "127.53.%d.%d" % (h[0], 1 + h[1] % 254)


def start_dns(run):
    """The resolver of the run's Linux jobs (scripts/ci_local_dns.py): `.localhost` names are the
    loopback address, as a GitHub-hosted runner's systemd-resolved answers them; every other
    name goes to the Docker host's resolver. Its address, for each job container's --dns."""
    addr = dns_address(run.token)
    name = "cilocal-%s-dns" % run.token
    arch = "linux/" + ("arm64" if platform.machine() in ("arm64", "aarch64") else "amd64")
    ensure_image(arch, run.say)
    r = docker("run", "-d", "--name", name, "--label", "%s=%s" % (RUN_LABEL, run.token), "--platform", arch,
               "--memory", "128m", "--cpus", "0.5", "--init", "--network", "host",
               "-v", DNS_SCRIPT + ":/ci-local/dns.py:ro", "--entrypoint", "python3", RUNNER_IMAGE,
               "-I", "/ci-local/dns.py", "--listen", addr)
    if r.returncode:
        raise RuntimeError("the run's resolver did not start: %s" % r.stderr.strip())
    for _ in range(100):
        if "resolving on" in docker("logs", name).stdout:
            return addr
        if docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "false":
            break
        time.sleep(0.1)
    raise RuntimeError("the run's resolver did not start: %s" % docker("logs", name).stderr[-300:])


class JobDocker:
    """The Docker socket of one job, and the clean-up of what the job created through it.

    A Linux job (act): the proxy runs in a container of the runner image beside the job, its
    socket in a volume of its own that the job container mounts at /var/run/docker.sock (act
    mounts no socket of its own). A macOS job: the proxy runs on this Mac, and the job's
    DOCKER_HOST names its socket."""

    def __init__(self, run, idx, native=False, temp=None):
        self.run = run
        self.label = "%s-%d" % (run.token, idx)
        self.name = "cilocal-%s-%d-docker" % (run.token, idx)
        self.native = native
        self.temp = temp
        self.proc = None
        self.since = time.time()
        self.socket = None

    def labels(self):
        return ["--label", "%s=%s" % (RUN_LABEL, self.run.token), "--label", "%s=%s" % (JOB_LABEL, self.label)]

    def start(self):
        self.since = time.time()
        if self.native:
            self.socket = os.path.join(self.temp, "docker.sock")
            self.proc = subprocess.Popen([sys.executable, "-I", PROXY_SCRIPT, "--listen", self.socket,
                                          "--upstream", mac_docker_socket(), "--parent", str(os.getpid()),
                                          *self.labels()],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         stdin=subprocess.DEVNULL, start_new_session=True)
            for _ in range(100):
                if os.path.exists(self.socket):
                    return self
                time.sleep(0.1)
            raise RuntimeError("the job's Docker socket did not start")
        arch = "linux/" + ("arm64" if platform.machine() in ("arm64", "aarch64") else "amd64")
        ensure_image(arch, self.run.say)
        r = docker("volume", "create", "--label", "%s=%s" % (RUN_LABEL, self.run.token), self.name)
        if r.returncode:
            raise RuntimeError("docker volume create %s: %s" % (self.name, r.stderr.strip()))
        r = docker("run", "-d", "--name", self.name, "--label", "%s=%s" % (RUN_LABEL, self.run.token),
                   "--platform", arch, "--memory", "256m", "--cpus", "1", "--init", "--network", "host",
                   "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", self.name + ":/sock",
                   "-v", PROXY_SCRIPT + ":/ci-local/proxy.py:ro", "--entrypoint", "python3", RUNNER_IMAGE,
                   "-I", "/ci-local/proxy.py", "--listen", "/sock/docker.sock", "--pick-ports", *self.labels())
        if r.returncode:
            raise RuntimeError("the job's Docker socket did not start: %s" % r.stderr.strip())
        for _ in range(100):
            if "listening on" in docker("logs", self.name).stdout:
                return self
            time.sleep(0.1)
        raise RuntimeError("the job's Docker socket did not start: %s" % docker("logs", self.name).stderr[-300:])

    def act_args(self):
        """act's flags: no socket of act's own; the job's socket at /var/run/docker.sock."""
        return ["--container-daemon-socket", "-"]

    def container_options(self):
        return " --mount type=volume,src=%s,dst=/var/run/docker.sock,volume-subpath=docker.sock" % self.name

    def env(self):
        return {"DOCKER_HOST": "unix://" + self.socket} if self.native else {}

    def stop(self, log):
        try:
            return sweep_job(self.label, self.since, log)
        finally:
            if self.proc is not None:
                self.proc.terminate()
                try:
                    self.proc.wait(10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            elif not self.native:
                docker("rm", "-f", self.name)
                docker("volume", "rm", "-f", self.name)


def act_name_prefix(token, index):
    # act names a job's objects act-<workflow name>-<job name>-<hash>, the name made safe for
    # Docker; the derived workflow's name starts with cilocal-<token>-<index>.
    return "cilocal-%s-%d-" % (token, index)


def resource_name(r):
    return "host port " + r.split(":", 1)[1] if r.startswith("port:") else "a Compose stack (one project, network and ports)"


def host_ports(job):
    """The host ports a job's services publish (two jobs with one port cannot run together)."""
    ports = set()
    for svc in (job.get("services") or {}).values():
        for p in (svc or {}).get("ports") or []:
            s = str(p)
            if ":" in s:
                host = s.split(":")[-2]
                if host.isdigit():
                    ports.add(int(host))
            elif s.isdigit():
                ports.add(int(s))
    return ports


# ---------------------------------------------------------------------------
# The native macOS runner: a job's steps run on this Mac, as a GitHub-hosted macOS runner runs
# them, in a copy of the tree of their own, with HOME, the tool cache and the temporary
# directory under the state directory.


BASE_PATH = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


class StepFailed(Exception):
    pass


class _FileLock:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.fh = open(path, "w")

    def __enter__(self):
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


def _read_kv_file(path):
    """name=value lines and name<<DELIM heredocs (GITHUB_ENV, GITHUB_OUTPUT)."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([^=<\s][^=<]*)<<(.+)$", line)
        if m:
            name, delim, val = m.group(1), m.group(2), []
            i += 1
            while i < len(lines) and lines[i] != delim:
                val.append(lines[i])
                i += 1
            out[name] = "\n".join(val)
        elif "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
        i += 1
    return out


def shell_command(shell, script):
    """argv of a `run:` step's shell, as GitHub's runner forms it."""
    if shell is None:
        return ["bash", "-e", script]
    s = str(shell).strip()
    if s == "bash":
        return ["bash", "--noprofile", "--norc", "-eo", "pipefail", script]
    if s == "sh":
        return ["sh", "-e", script]
    if s == "python":
        return ["python3" if not shutil.which("python") else "python", script]
    if s in ("pwsh", "powershell"):
        return ["pwsh", "-command", ". '%s'" % script]
    if "{0}" in s:
        return [p.replace("{0}", script) for p in s.split()]
    raise StepFailed("shell %r is not supported" % s)


# A GitHub-hosted macOS runner has rustup: CARGO_HOME and RUSTUP_HOME are set and $CARGO_HOME/bin
# (rustup and its proxies) is on the PATH, so a `run: rustup toolchain install` step needs no setup
# action. A native job gets the same from this Mac's rustup: the proxies are links to it under the
# tool cache's CARGO_HOME, and the toolchains go to the tool cache's RUSTUP_HOME, never ~/.rustup.
RUSTUP_PROXIES = ("rustup", "cargo", "rustc", "rustdoc", "rust-gdb", "rust-gdbserver", "rust-lldb",
                  "cargo-clippy", "clippy-driver", "cargo-fmt", "rustfmt", "cargo-miri", "rust-analyzer")


def host_rustup(home=None):
    """This Mac's rustup (Homebrew's, or rustup.rs's in ~/.cargo/bin), or None. `home` is this Mac's
    home directory (default: the one ci-local runs with; a native job's HOME is another)."""
    home = home or os.path.expanduser("~")
    return shutil.which("rustup", path=BASE_PATH + ":" + os.path.join(home, ".cargo", "bin"))


def runner_rustup(tool_cache, rustup):
    """The environment a native job has rustup in, as a GitHub-hosted macOS runner has it:
    {CARGO_HOME, RUSTUP_HOME} under `tool_cache`, with $CARGO_HOME/bin holding rustup and its
    proxies (links to `rustup`, which dispatches on the name it is run as)."""
    cargo_home = os.path.join(tool_cache, "cargo")
    bindir = os.path.join(cargo_home, "bin")
    os.makedirs(bindir, exist_ok=True)
    target = os.path.realpath(rustup)
    with _FileLock(os.path.join(tool_cache, ".rustup-proxies.lock")):     # parallel native jobs
        for name in RUSTUP_PROXIES:
            link = os.path.join(bindir, name)
            if os.path.islink(link):
                if os.readlink(link) == target:
                    continue
            elif os.path.exists(link):
                continue                # a real file (a tool a job installed there): not rustup's to replace
            tmp = link + ".ci-local-new"
            if os.path.lexists(tmp):
                os.remove(tmp)
            os.symlink(target, tmp)
            os.replace(tmp, link)
    return {"CARGO_HOME": cargo_home, "RUSTUP_HOME": os.path.join(tool_cache, "rustup")}


# A GitHub-hosted macOS runner has a default keychain (its user's login keychain, unlocked), so a
# test that stores an item in "the" keychain works there. A native job's HOME is the state
# directory's, where macOS finds none ("A default keychain could not be found"). The job gets one of
# its own: a keychain in that HOME, unlocked, made the default and the search list of the user domain
# in that HOME's Library/Preferences/com.apple.security.plist, which is where `security` reads and
# writes the user domain under $HOME. This Mac's own default keychain and search list (the person's
# real HOME) are never read nor written; the keychain holds only what the jobs' tests store.
RUNNER_KEYCHAIN = "ci-local.keychain-db"


def runner_keychain(home, security="/usr/bin/security"):
    """Make a throwaway keychain under `home` (a native job's HOME, never this Mac user's own) the
    user domain's default and only keychain for every process run with HOME=`home`; it is unlocked
    and never locks, as a runner's login keychain. Returns its path; raises RuntimeError when the
    default it reads back is not that keychain."""
    if os.path.realpath(home) == os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir):
        raise RuntimeError("refusing to set the keychain of this Mac user's own home %s" % home)
    keychains = os.path.join(home, "Library", "Keychains")
    # Without Library/Preferences, `security default-keychain -s` exits 0 and keeps nothing.
    os.makedirs(os.path.join(home, "Library", "Preferences"), exist_ok=True)
    os.makedirs(keychains, exist_ok=True)
    path = os.path.join(keychains, RUNNER_KEYCHAIN)
    env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}

    def sec(*args):
        p = subprocess.run([security, *args], env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError("security %s: %s" % (args[0], (p.stderr or p.stdout).strip()))
        return p.stdout

    with _FileLock(os.path.join(keychains, ".ci-local.lock")):            # parallel native jobs
        if not os.path.exists(path):
            sec("create-keychain", "-p", "", path)    # an empty password: nothing to keep secret
        # Unlocked first: it is locked after a restart of the Mac, and changing the settings of a
        # locked keychain asks the person at the Mac for its password.
        sec("unlock-keychain", "-p", "", path)
        sec("set-keychain-settings", path)            # no timeout, no lock on sleep
        sec("list-keychains", "-d", "user", "-s", path)
        sec("default-keychain", "-d", "user", "-s", path)
        got = sec("default-keychain", "-d", "user").strip().strip('"')
    if os.path.realpath(got) != os.path.realpath(path):
        raise RuntimeError("the job's default keychain is %r, not %s" % (got, path))
    return path


class NativeRunner:
    def __init__(self, run, unit, needs_ctx, log, idx=0):
        self.run = run
        self.unit = unit
        self.needs_ctx = needs_ctx
        self.log = log
        self.base = os.path.join(run.dir, "native", unit.slug)
        self.workspace = os.path.join(self.base, "work", os.path.basename(run.src))
        # A short temporary directory, as a runner's is: a Unix socket path under it (a test
        # host's pipe, say) must fit macOS's 104 bytes.
        self.temp = tempfile.mkdtemp(prefix="ci-local-", dir="/tmp")
        self.tool_cache = os.path.join(run.state, "toolcache-macos")
        self.home = os.path.join(run.state, "home-macos")
        for d in (self.workspace, self.temp, self.tool_cache, self.home):
            os.makedirs(d, exist_ok=True)
        self.env = {}          # GITHUB_ENV additions
        self.path = []         # GITHUB_PATH additions (newest first)
        self.steps = {}
        self.status = "success"
        self.job_backend = "native-" + unit.slug
        self.docker = JobDocker(run, idx, native=True, temp=self.temp)
        # The runner image's own environment and PATH (rustup, as a GitHub-hosted macOS runner has it)
        rustup = host_rustup()
        self.image_env = runner_rustup(self.tool_cache, rustup) if rustup else {}
        self.image_path = ":".join(([os.path.join(self.image_env["CARGO_HOME"], "bin")] if rustup else [])
                                   + [BASE_PATH])
        # ... and a default keychain, unlocked, in the job's HOME
        runner_keychain(self.home)

    # -- contexts
    def ctx(self, env):
        u = self.unit
        gh = dict(u.event_ctx, token=self.run.gh_token or "", workspace=self.workspace, job=u.job_id.rsplit("/", 1)[-1],
                  workflow=u.wf_name, action_path="", event_path=self.run.event_path)
        return {"github": gh, "env": env, "vars": {}, "secrets": dict({"GITHUB_TOKEN": self.run.gh_token or ""},
                                **{n: self.run.gh_token or "" for n in GH_STANDIN_SECRETS if self.unit.standin_steps}),
                "matrix": u.cell or {}, "strategy": {"fail-fast": False, "job-index": 0, "job-total": 1,
                                                     "max-parallel": 1},
                "needs": self.needs_ctx, "inputs": u.inputs or {}, "steps": self.steps,
                "job": {"status": self.status, "services": {}, "container": {}},
                "runner": {"os": "macOS", "arch": "ARM64", "name": "ci-local", "temp": self.temp,
                           "tool_cache": self.tool_cache, "environment": "github-hosted", "debug": ""}}

    def eval(self, v, env):
        return ex.interpolate_value(v, self.ctx(env), self.status, self.workspace)

    def base_env(self):
        u = self.unit
        gh = u.event_ctx
        e = {"HOME": self.home, "USER": os.environ.get("USER", "runner"), "LANG": "en_US.UTF-8",
             "LC_ALL": "en_US.UTF-8", "TMPDIR": self.temp, "SHELL": "/bin/bash", "TERM": "dumb",
             "CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64",
             "RUNNER_NAME": "ci-local", "RUNNER_TEMP": self.temp, "RUNNER_TOOL_CACHE": self.tool_cache,
             **self.docker.env(),
             "RUNNER_ENVIRONMENT": "github-hosted", "ImageOS": "macos15",
             "GITHUB_WORKSPACE": self.workspace, "GITHUB_REPOSITORY": REPOSITORY,
             "GITHUB_REPOSITORY_OWNER": REPOSITORY.split("/")[0], "GITHUB_EVENT_NAME": gh["event_name"],
             "GITHUB_EVENT_PATH": self.run.event_path, "GITHUB_SHA": gh["sha"], "GITHUB_REF": gh["ref"],
             "GITHUB_REF_NAME": gh["ref_name"], "GITHUB_REF_TYPE": gh["ref_type"],
             "GITHUB_HEAD_REF": gh["head_ref"], "GITHUB_BASE_REF": gh["base_ref"],
             "GITHUB_SERVER_URL": gh["server_url"], "GITHUB_API_URL": gh["api_url"],
             "GITHUB_GRAPHQL_URL": gh["graphql_url"], "GITHUB_ACTOR": "ci-local",
             "GITHUB_TRIGGERING_ACTOR": "ci-local", "GITHUB_RUN_ID": gh["run_id"], "GITHUB_RUN_NUMBER": "1",
             "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW": u.wf_name, "GITHUB_JOB": u.job_id.rsplit("/", 1)[-1],
             "GITHUB_RETENTION_DAYS": "90", **self.image_env}
        return e

    # -- the job
    def execute(self):
        try:
            self.docker.start()
            try:
                return self._execute()
            finally:
                self.docker.stop(self.log)
        finally:
            if not self.run.args.keep_tree:
                shutil.rmtree(self.temp, ignore_errors=True)

    def _execute(self):
        u = self.unit
        doc, job = u.wf_doc, u.job
        started = time.time()
        timeout = float(job.get("timeout-minutes") or 360) * 60
        env = self.base_env()
        try:
            for k, v in (doc.get("env") or {}).items():
                env[k] = ex.to_string(self.eval(v, env))
            for k, v in (job.get("env") or {}).items():
                env[k] = ex.to_string(self.eval(v, env))
        except ex.ExpressionError as e:
            self.log("error: %s" % e)
            return "failure", {}
        job_env = env
        defaults = dict(((doc.get("defaults") or {}).get("run") or {}))
        defaults.update((job.get("defaults") or {}).get("run") or {})
        skipped = {i: (lab, why) for i, lab, why in u.skipped_steps}
        for i, st in enumerate(job.get("steps") or []):
            lab = step_label(st, i + 1)
            sid = str(st.get("id") or "__step_%d" % i)
            if time.time() - started > timeout:
                self.log("error: the job ran past its timeout-minutes")
                self.status = "failure"
                break
            if i in skipped:
                self.log("::group::%s\nci-local: skipped here: %s\n::endgroup::" % (lab, skipped[i][1]))
                self.steps[sid] = {"outcome": "skipped", "conclusion": "skipped", "outputs": {}}
                continue
            env = dict(job_env)
            env.update(self.env)
            try:
                ok = ex.condition(st.get("if"), self.ctx(env), self.status, self.workspace)
            except ex.ExpressionError as e:
                self.log("error in the condition of %r: %s" % (lab, e))
                self.status = "failure"
                continue
            if not ok:
                self.log("ci-local: step %r skipped (its condition is false)" % lab)
                self.steps[sid] = {"outcome": "skipped", "conclusion": "skipped", "outputs": {}}
                continue
            try:
                lab = ex.to_string(self.eval(lab, env))
                for k, v in (st.get("env") or {}).items():
                    env[k] = ex.to_string(self.eval(v, env))
            except ex.ExpressionError as e:
                self.log("error in step %r: %s" % (lab, e))
                self.status = "failure"
                continue
            self.log("::group::%s" % lab)
            t0 = time.time()
            outputs, outcome = {}, "success"
            try:
                step_timeout = float(st.get("timeout-minutes") or 0) * 60 or None
                if st.get("uses"):
                    outputs = self.action(st, env) or {}
                else:
                    outputs = self.shell(st, env, defaults, step_timeout)
            except StepFailed as e:
                self.log("error: %s" % e)
                outcome = "failure"
            except ex.ExpressionError as e:
                self.log("error: %s" % e)
                outcome = "failure"
            coe = st.get("continue-on-error")
            if isinstance(coe, str):
                coe = ex.truthy(self.eval(coe, env))
            conclusion = "success" if outcome == "success" or coe else "failure"
            self.steps[sid] = {"outcome": outcome, "conclusion": conclusion, "outputs": outputs}
            self.log("ci-local: %s %s (%.1fs)\n::endgroup::" % (lab, outcome, time.time() - t0))
            if conclusion == "failure":
                self.status = "failure"
        outs = {}
        env = dict(job_env)
        env.update(self.env)
        for k, v in (job.get("outputs") or {}).items():
            try:
                outs[k] = ex.to_string(self.eval(v, env))
            except ex.ExpressionError:
                outs[k] = ""
        return self.status, outs

    def _files(self):
        files = {}
        for name in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"):
            fd, p = tempfile.mkstemp(prefix=name.lower() + "-", dir=self.temp)
            os.close(fd)
            files[name] = p
        return files

    def _absorb(self, files):
        self.env.update(_read_kv_file(files["GITHUB_ENV"]))
        with open(files["GITHUB_PATH"], encoding="utf-8") as fh:
            for line in fh.read().splitlines():
                if line.strip():
                    self.path.insert(0, line.strip())
        out = _read_kv_file(files["GITHUB_OUTPUT"])
        for p in files.values():
            os.remove(p)
        return out

    def _proc_env(self, env, files=None):
        e = dict(env)
        e.update(files or {})
        e["PATH"] = ":".join(self.path + [env.get("PATH") or self.image_path]) if "PATH" not in self.env else \
            ":".join(self.path + [self.env["PATH"]])
        return {k: ex.to_string(v) for k, v in e.items()}

    def _exec(self, argv, env, cwd, timeout=None):
        self.log("$ " + " ".join(argv))
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        self.run.children.add(p)
        timer = None
        if timeout:
            timer = threading.Timer(timeout, lambda: _terminate(p))
            timer.start()
        try:
            for raw in iter(p.stdout.readline, b""):
                self.log(raw.decode("utf-8", "replace").rstrip("\n"))
            p.wait()
        finally:
            if timer:
                timer.cancel()
            self.run.children.discard(p)
        return p.returncode

    def shell(self, st, env, defaults, timeout):
        ctx = self.ctx(env)
        script = ex.interpolate(str(st.get("run") or ""), ctx, self.status, self.workspace)
        wd = st.get("working-directory") or defaults.get("working-directory")
        wd = ex.to_string(self.eval(wd, env)) if wd else ""
        cwd = wd if os.path.isabs(wd) else os.path.join(self.workspace, wd)
        if not os.path.isdir(cwd):
            raise StepFailed("working directory %s does not exist" % cwd)
        shell = st.get("shell") or defaults.get("shell")
        fd, path = tempfile.mkstemp(suffix=".py" if shell == "python" else ".sh", dir=self.temp)
        with os.fdopen(fd, "w") as fh:
            fh.write(script)
        files = self._files()
        rc = self._exec(shell_command(shell, path), self._proc_env(env, files), cwd, timeout)
        out = self._absorb(files)
        if rc != 0:
            raise StepFailed("the step exited %d" % rc)
        return out

    # -- the actions this runner provides
    def action(self, st, env):
        name = action_name(st["uses"])
        w = {k: ex.to_string(self.eval(v, env)) for k, v in (st.get("with") or {}).items()}
        fn = {"actions/checkout": self.a_checkout, "actions/setup-dotnet": self.a_setup_dotnet,
              "actions/setup-python": self.a_setup_python, "actions/setup-node": self.a_setup_node,
              "actions/upload-artifact": self.a_upload, "actions/download-artifact": self.a_download,
              "dtolnay/rust-toolchain": self.a_rust, "swatinem/rust-cache": self.a_nocache,
              "actions/cache": self.a_nocache}.get(name)
        if fn is None:
            raise StepFailed("action %s has no native runner" % name)
        return fn(st, w, env)

    def a_nocache(self, st, w, env):
        self.log("ci-local: %s: no cache here (the run's tool cache persists instead)" % st["uses"])
        return {"cache-hit": "false"}

    def a_checkout(self, st, w, env):
        dest = os.path.join(self.workspace, w.get("path", ""))
        os.makedirs(dest, exist_ok=True)
        repo = w.get("repository", "")
        if repo and repo.lower() != REPOSITORY.lower():
            # Another (public) repository, cloned as actions/checkout clones it, without a token.
            ref = w.get("ref", "")
            penv = dict(self._proc_env(env), GIT_TERMINAL_PROMPT="0")
            if w.get("token"):
                # The token as an HTTP header for this one clone, through git's environment
                # configuration: never on a command line, never in the clone's config.
                basic = base64.b64encode(("x-access-token:" + w["token"]).encode()).decode()
                penv.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                            GIT_CONFIG_VALUE_0="AUTHORIZATION: basic " + basic)
            if self._exec(["git", "clone", "--quiet", "https://github.com/%s.git" % repo, dest], penv, self.workspace):
                raise StepFailed("cloning %s failed" % repo)
            if ref and self._exec(["git", "-C", dest, "checkout", "--quiet", "--detach", ref], penv, self.workspace):
                raise StepFailed("checking out %s of %s failed" % (ref, repo))
            return {"ref": ref, "commit": git("rev-parse", "HEAD", cwd=dest)}
        if w.get("sparse-checkout"):
            self.log("ci-local: the whole tree is checked out (it holds the sparse paths)")
        r = subprocess.run(["cp", "-cR", self.run.src + "/.", dest], capture_output=True, text=True)
        if r.returncode != 0:
            r = subprocess.run(["cp", "-R", self.run.src + "/.", dest], capture_output=True, text=True)
            if r.returncode != 0:
                raise StepFailed("copying the tree: " + r.stderr.strip())
        self.log("ci-local: the tree of this run copied to %s" % dest)
        return {"ref": self.unit.event_ctx["ref"], "commit": self.unit.event_ctx["sha"]}

    def a_setup_dotnet(self, st, w, env):
        sha = st["uses"].split("@", 1)[1].split()[0]
        root = os.path.join(self.tool_cache, "dotnet")
        script = os.path.join(self.tool_cache, "install-dotnet-%s.sh" % sha)
        with _FileLock(os.path.join(self.tool_cache, "dotnet.lock")):
            if not os.path.exists(script):
                # The installer setup-dotnet itself runs, from the commit the workflow pins.
                url = "https://raw.githubusercontent.com/actions/setup-dotnet/%s/externals/install-dotnet.sh" % sha
                self.log("ci-local: fetching %s" % url)
                urllib.request.urlretrieve(url, script + ".part")
                os.replace(script + ".part", script)
            installs = []
            gj = w.get("global-json-file")
            if gj:
                installs.append(["--jsonfile", os.path.join(self.workspace, gj)])
            for v in (w.get("dotnet-version") or "").split():
                v = v.strip()
                if re.fullmatch(r"\d+\.\d+(\.x|\.\*)?", v) or re.fullmatch(r"\d+(\.x)?", v):
                    installs.append(["--channel", re.sub(r"\.(x|\*)$", "", v)])
                elif v:
                    installs.append(["--version", v])
            penv = self._proc_env(env)
            for args in installs:
                rc = self._exec(["bash", script, "--install-dir", root, "--no-path", *args], penv, self.workspace)
                if rc != 0:
                    raise StepFailed("installing .NET %s failed" % " ".join(args))
        self.env["DOTNET_ROOT"] = root
        self.path.insert(0, root)
        return {}

    def a_setup_python(self, st, w, env):
        ver = w.get("python-version") or ""
        if not ver and w.get("python-version-file"):
            with open(os.path.join(self.workspace, w["python-version-file"])) as fh:
                ver = fh.read().strip().split()[0]
        ver = ver.strip()
        cands = ["python" + ver] if ver else ["python3"]
        found = None
        for c in cands:
            for d in BASE_PATH.split(":") + ["/Library/Frameworks/Python.framework/Versions/%s/bin" % ver]:
                p = os.path.join(d, c)
                if os.path.exists(p):
                    found = p
                    break
            if found:
                break
        if not found:
            raise StepFailed("Python %s is not installed on this Mac (brew install python@%s), "
                             "the version the job sets up" % (ver, ver))
        venv = os.path.join(self.temp, "python-" + (ver or "3"))
        rc = self._exec([found, "-m", "venv", venv], self._proc_env(env), self.workspace)
        if rc != 0:
            raise StepFailed("making the Python environment failed")
        self.path.insert(0, os.path.join(venv, "bin"))
        self.env["pythonLocation"] = venv
        out = subprocess.run([os.path.join(venv, "bin", "python"), "-c", "import platform;print(platform.python_version())"],
                             capture_output=True, text=True).stdout.strip()
        return {"python-version": out, "python-path": os.path.join(venv, "bin", "python")}

    def a_setup_node(self, st, w, env):
        ver = w.get("node-version") or ""
        if not ver and w.get("node-version-file"):
            with open(os.path.join(self.workspace, w["node-version-file"])) as fh:
                ver = fh.read().strip().lstrip("v")
        ver = ver.lstrip("v")
        with _FileLock(os.path.join(self.tool_cache, "node.lock")):
            if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
                with urllib.request.urlopen("https://nodejs.org/dist/index.json") as r:
                    index = json.load(r)
                pick = [x["version"].lstrip("v") for x in index if (x["version"].lstrip("v") + ".").startswith(ver + ".")]
                if not pick:
                    raise StepFailed("no Node release matches %s" % ver)
                ver = pick[0]
            dest = os.path.join(self.tool_cache, "node", ver)
            if not os.path.isdir(dest):
                name = "node-v%s-darwin-arm64.tar.gz" % ver
                base = "https://nodejs.org/dist/v%s/" % ver
                with urllib.request.urlopen(base + "SHASUMS256.txt") as r:
                    sums = dict(reversed(l.split()) for l in r.read().decode().splitlines() if l.strip())
                tgz = os.path.join(self.tool_cache, name)
                urllib.request.urlretrieve(base + name, tgz)
                if _sha256_file(tgz) != sums.get(name):
                    os.remove(tgz)
                    raise StepFailed("%s does not have the sha256 nodejs.org publishes" % name)
                tmp = dest + ".part"
                shutil.rmtree(tmp, ignore_errors=True)
                with tarfile.open(tgz) as tf:
                    tf.extractall(tmp, filter="tar")
                os.replace(os.path.join(tmp, "node-v%s-darwin-arm64" % ver), dest)
                shutil.rmtree(tmp, ignore_errors=True)
                os.remove(tgz)
        self.path.insert(0, os.path.join(dest, "bin"))
        return {"node-version": "v" + ver}

    def a_rust(self, st, w, env):
        tc = w.get("toolchain") or st["uses"].split("@", 1)[1].split()[0]
        if re.fullmatch(r"[0-9a-f]{40}", tc):
            raise StepFailed("dtolnay/rust-toolchain pinned to a commit needs the toolchain input")
        self.env.setdefault("RUSTUP_HOME", os.path.join(self.tool_cache, "rustup"))
        self.env.setdefault("CARGO_HOME", os.path.join(self.tool_cache, "cargo"))
        rustup = host_rustup()
        if not rustup:
            raise StepFailed("rustup is not installed on this Mac")
        args = [rustup, "toolchain", "install", tc, "--profile", "minimal", "--no-self-update"]
        for c in re.split(r"[\s,]+", w.get("components", "")):
            if c:
                args += ["-c", c]
        for t in re.split(r"[\s,]+", w.get("targets", w.get("target", ""))):
            if t:
                args += ["-t", t]
        e = dict(env)
        e.update(self.env)
        if self._exec(args, self._proc_env(e), self.workspace) != 0:
            raise StepFailed("rustup failed")
        self.env["RUSTUP_TOOLCHAIN"] = tc
        self.path.insert(0, os.path.join(self.env["CARGO_HOME"], "bin"))
        self.path.insert(0, os.path.dirname(rustup))
        return {"name": tc}

    def a_upload(self, st, w, env):
        name = w.get("name") or "artifact"
        patterns = [p.strip() for p in (w.get("path") or "").splitlines() if p.strip()]
        hidden = w.get("include-hidden-files", "false") == "true"
        files = set()
        for p in patterns:
            neg = p.startswith("!")
            pat = p[1:] if neg else p
            full = pat if os.path.isabs(pat) else os.path.join(self.workspace, pat)
            hits = []
            for m in _glob.glob(full, recursive=True):
                if os.path.isdir(m):
                    for d, _, ns in os.walk(m):
                        hits += [os.path.join(d, n) for n in ns]
                else:
                    hits.append(m)
            if not hidden:
                hits = [h for h in hits if not any(part.startswith(".") for part in os.path.relpath(h, os.path.dirname(full.split("*")[0].rstrip("/")) or "/").split(os.sep))]
            files = files - set(hits) if neg else files | set(hits)
        if not files:
            how = w.get("if-no-files-found", "warn")
            msg = "no files match %s" % ", ".join(patterns)
            if how == "error":
                raise StepFailed(msg)
            self.log(("warning: " if how == "warn" else "") + msg)
            return {}
        roots = [os.path.dirname(p.split("*")[0].rstrip("/")) if "*" in p or os.path.isfile(p) else p.rstrip("/")
                 for p in [x if os.path.isabs(x) else os.path.join(self.workspace, x) for x in patterns if not x.startswith("!")]]
        root = os.path.commonpath(roots) if roots else self.workspace
        if os.path.isfile(root):
            root = os.path.dirname(root)
        store = self.run.store
        overwrite = w.get("overwrite", "false") == "true"
        if overwrite:
            store.delete(name)
        if store.create(name, "application/zip", self.job_backend) is None:
            raise StepFailed("an artifact named %s exists in this run" % name)
        buf = os.path.join(self.temp, "artifact.zip")
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in sorted(files):
                zf.write(f, os.path.relpath(f, root))
        with open(buf, "rb") as fh:
            store.put_whole(name, fh.read())
        m = store.finalize(name, os.path.getsize(buf), None)
        os.remove(buf)
        self.log("ci-local: uploaded %d files as artifact %s" % (len(files), name))
        return {"artifact-id": str(m["id"]), "artifact-digest": m["digest"].split(":", 1)[1]}

    def a_download(self, st, w, env):
        store = self.run.store
        path = w.get("path") or ""
        dest = path if os.path.isabs(path) else os.path.join(self.workspace, path)
        name, pattern = w.get("name"), w.get("pattern")
        merge = w.get("merge-multiple", "false") == "true"
        arts = store.all()
        if name:
            arts = [a for a in arts if a["name"] == name]
            if not arts:
                raise StepFailed("artifact %s not found in this run" % name)
        elif pattern:
            arts = [a for a in arts if ex.glob_match(pattern, a["name"])]
        for a in arts:
            d = dest if (name or merge) else os.path.join(dest, a["name"])
            os.makedirs(d, exist_ok=True)
            if a["mime"] == "application/zip":
                with zipfile.ZipFile(store.blob_path(a["name"])) as zf:
                    zf.extractall(d)
            else:
                shutil.copy(store.blob_path(a["name"]), os.path.join(d, a["name"]))
            self.log("ci-local: artifact %s downloaded to %s" % (a["name"], d))
        return {"download-path": dest}


def _terminate(p):
    """End a child this run started (its own process group), politely first."""
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    try:
        p.wait(20)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def terminate_all(children):
    """End every child at once (each is given its 20 s side by side, not one after the other)."""
    ts = [threading.Thread(target=_terminate, args=(p,), daemon=True) for p in list(children)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


# After Ctrl-C, how long the running jobs have to end by themselves (act removes its containers)
# before they are stopped; a second Ctrl-C stops them at once.
INTERRUPT_GRACE = 30


def on_interrupt(run, signum):
    """A signal to end the run (SIGINT, SIGTERM, SIGHUP). The handler only counts it and hands
    the work to a thread: it runs on the main thread, which may hold the log's lock."""
    run.interrupts = getattr(run, "interrupts", 0) + 1
    run.stop = True
    first = run.interrupts == 1
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)

    def work():
        if not first:
            run.say("%s again: stopping the running jobs now" % name)
            terminate_all(run.children)
            return
        run.say("interrupted (%s): ending the running jobs (%d s, then they are stopped; Ctrl-C again stops "
                "them now), then removing everything of this run on the Docker daemon" % (name, INTERRUPT_GRACE))
        for p in list(run.children):
            try:
                os.killpg(p.pid, signal.SIGINT)
            except (ProcessLookupError, PermissionError):
                pass
        end = time.time() + INTERRUPT_GRACE
        while run.children and time.time() < end and run.interrupts == 1:
            time.sleep(0.5)
        if run.children and run.interrupts == 1:
            run.say("the running jobs did not end in %d s: stopping them" % INTERRUPT_GRACE)
            terminate_all(run.children)
    threading.Thread(target=work, daemon=True).start()


def remove_runs(tokens, runs_dir=None, out=print):
    """--remove-run: remove what each run left; refused for a run that holds its lock."""
    rc = 0
    for token in tokens:
        if not RUN_ID.match(token):
            out("ci-local: %r is not a run id (six hexadecimal digits, as in cilocal-<id>-dns)" % token)
            rc = 2
            continue
        state, info = run_state(token, runs_dir)
        if state == "live":
            out("ci-local: run %s is running (pid %s): nothing removed" % (token, info.get("pid", "?")))
            rc = 1
            continue
        removed = remove_run(token, info.get("dir"), None)
        out("ci-local: run %s: removed %s" % (token, ", ".join(removed) or "nothing (none of its objects is left)"))
        if state == "over" and token not in run_ids_on_daemon():
            try:
                os.unlink(os.path.join(runs_dir or RUNS_DIR, token + ".lock"))
            except FileNotFoundError:
                pass
    return rc


# ---------------------------------------------------------------------------
# What decides a cell's outcome: its fingerprint. A recorded PASS is reused only for an equal one
# (Scheduler.reusable), so every input that could change the outcome is in it; where it is not
# clear whether one does, it is in. Left out, because they cannot change whether a cell passes:
# --parallel, --heavy-parallel, --paths (it chooses which cells run, not how), --keep-tree,
# --min-free-gb and --state-dir. Not in it either: what a job fetches from the network while it
# runs (a package index, the newest patch of a toolchain channel), as on GitHub.

# ci-local's own files: a change to any of them reruns every cell.
CI_LOCAL_FILES = ("ci_local.py", "ci_local_expr.py", "ci_local_results.py", "ci_local_dns.py",
                  "ci_local_docker_proxy.py", "ci_local_link_lld.sh", "ci-local.sh", "ci-local-constraints.txt",
                  "ci-local-constraints.hashes.txt")
# The environment act and its jobs inherit that can change what they do (values are hashed, never kept).
FINGERPRINT_ENV = re.compile(r"^(?:ACT_|DOCKER_|CI_LOCAL_|BUILDX_|COMPOSE_)")


def _probe(argv, env=None, cwd=None):
    """A tool's answer (its version), or why there is none: either way part of a fingerprint."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=env, cwd=cwd,
                           stdin=subprocess.DEVNULL, start_new_session=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "unavailable: %s" % type(e).__name__
    out = (r.stdout + r.stderr).strip()
    return out if r.returncode == 0 else "exit %d: %s" % (r.returncode, out[:500])


def ci_local_code():
    here = os.path.dirname(os.path.abspath(__file__))
    return {n: cr.file_digest(os.path.join(here, n)) for n in CI_LOCAL_FILES}


def run_fingerprint(run, sha, base_sha, ref, head_ref):
    """What every cell's fingerprint holds: the tree and its history as the jobs see it, the
    event, the options that change how a cell runs, ci-local's own code, the runner image, act,
    and the Docker engine."""
    a = run.args
    return {
        "schema": 1,
        "tree": run.tree,                       # tracked and untracked files, not the ignored ones
        "head": sha, "head_ref": head_ref, "base": base_sha,
        # the branches a job's clone carries (prune_refs): gitleaks and `git log --all` read them
        "origin_refs": cr.digest(git("for-each-ref", "--format=%(refname) %(objectname)", "refs/remotes/origin",
                                     cwd=run.root)),
        "repository": REPOSITORY, "event": a.event, "ref": ref,
        "options": {"amd64": bool(a.amd64), "bind": a.bind, "gh_token": bool(a.gh_token),
                    "no_needs": bool(a.no_needs)},
        "ci_local": ci_local_code(),
        "runner_image": RUNNER_IMAGE, "rustup": RUSTUP_VERSION,
        "runner": {"cpus": RUNNER_CPUS, "memory_gb": RUNNER_MEMORY_GB},
        "act": _probe(["act", "--version"]),
        "docker": _probe(["docker", "version", "--format",
                          "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}} {{.Server.KernelVersion}}"]),
        "host_arch": platform.machine(),
        "env": cr.digest(sorted((k, v) for k, v in os.environ.items() if FINGERPRINT_ENV.match(k))),
    }


def host_toolchain():
    """The tools of this Mac a native-macos cell runs with: macOS, Xcode and its compiler, git,
    bash, rustup (its toolchains go to the tool cache, by the job's own pin), and each Python
    setup-python can pick."""
    env = dict(os.environ, PATH=BASE_PATH)
    pythons = set()
    for d in BASE_PATH.split(":") + sorted(_glob.glob("/Library/Frameworks/Python.framework/Versions/*/bin")):
        for p in _glob.glob(os.path.join(d, "python3*")):
            if re.fullmatch(r"python3(\.\d+)?", os.path.basename(p)):
                pythons.add(p)
    rustup = host_rustup()
    return {
        "macos": platform.mac_ver()[0], "build": _probe(["sw_vers", "-buildVersion"]), "machine": platform.machine(),
        "xcode": _probe(["xcode-select", "-p"]), "sdk": _probe(["xcrun", "--show-sdk-version"], env=env),
        "clang": _probe(["clang", "--version"], env=env), "git": _probe(["git", "--version"], env=env),
        "bash": _probe(["bash", "--version"], env=env).split("\n")[0],
        "rustup": _probe([rustup, "--version"], env=env, cwd="/") if rustup else None,
        "pythons": {p: "%s %s" % (_probe([p, "--version"], env=env), os.path.realpath(p)) for p in sorted(pythons)},
    }


def cell_fingerprint(run, u, needs_ctx):
    """The sha256 of everything that decides the outcome of cell `u` in this run: what every cell
    holds (run_fingerprint), the cell itself (its workflow, job, matrix values, class, runner,
    how its tree reaches it, its skipped and stood-in steps, its inputs), the results and outputs
    of the jobs it needs, and, for the cells that use them, the emulator and this Mac's tools."""
    f = dict(run.fp_base, cell={
        "uid": u.uid, "workflow": u.wf, "job": u.job_id, "matrix": u.cell, "class": u.cls, "runner": u.label,
        "bind": u.bind, "arm_for_x86": u.arm_for_x86, "skipped_steps": u.skipped_steps,
        "standin_steps": u.standin_steps, "inputs": getattr(u, "inputs", None),
        "caller": u.caller[0] if u.caller else None}, needs=needs_ctx)
    if u.cls == "emulated-amd64":
        f["emulator"] = run.emulator
    if u.cls == "native-macos":
        f["host"] = run.host_toolchain()
    return cr.digest(f)


def resume_command(run):
    """The command that goes on from this run: the same one, without --fresh (which would run
    every cell again)."""
    argv = [a for a in run.argv if a != "--fresh"]
    return "scripts/ci-local.sh" + ("" if not argv else " " + " ".join(shlex.quote(a) for a in argv))


# ---------------------------------------------------------------------------
# A run.

class Run:
    def __init__(self, args, units, token=None):
        self.args = args
        self.root = args.root
        self.state = os.path.abspath(args.state_dir or os.path.join(self.root, ".scratch", "ci-local"))
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.dir = os.path.join(self.state, stamp)
        n = 1
        while os.path.exists(self.dir):
            n += 1
            self.dir = os.path.join(self.state, "%s-%d" % (stamp, n))
        os.makedirs(self.dir)
        self.token = token or _secrets.token_hex(3)     # main: the id of the run's lock (RunLock)
        self.src = os.path.join(self.dir, "src", os.path.basename(self.root.rstrip("/")))
        self.event_path = os.path.join(self.dir, "event.json")
        self.empty = os.path.join(self.dir, "empty")
        open(self.empty, "w").close()
        self.children = set()
        self.lock = threading.Lock()
        self.stop = False
        self.interrupts = 0             # the signals that ended it (on_interrupt)
        self.units = units
        self.results = {}
        self.gh_token = None
        self.emulator = None
        self.dns = None                 # the address of the run's resolver (start_dns)
        self.tree = None                # the git tree id of the tree the jobs run on (snapshot)
        self.records = None             # the recorded passes (ci_local_results.Records), set by main
        self.fp_base = None             # what every cell's fingerprint holds (run_fingerprint)
        self.recorded = []              # the fingerprints this run recorded
        self.argv = []                  # the command line, for "run the same command again"
        self._host = None
        self.run_log = open(os.path.join(self.dir, "run.log"), "a", encoding="utf-8")

    def redact(self, text):
        """The text with the --gh-token value masked (act masks secrets too; this is the backstop
        for every line ci-local writes)."""
        if self.gh_token and self.gh_token in text:
            text = text.replace(self.gh_token, "***")
        return text

    def say(self, msg):
        line = "%s %s" % (time.strftime("%H:%M:%S"), self.redact(msg))
        with self.lock:
            # The terminal may be gone (closed, or the command that started this run ended):
            # a line that cannot be printed never stops the run, nor its clean-up.
            try:
                print(line, flush=True)
            except (OSError, ValueError):
                pass
            self.run_log.write(line + "\n")
            self.run_log.flush()

    def host_toolchain(self):
        """The Mac's tools a native-macos cell uses, read once per run (cell_fingerprint)."""
        if self._host is None:
            self._host = host_toolchain()
        return self._host

    # -- the tree every job runs on
    def prune_refs(self, sha):
        """The branches a checkout with `fetch-depth: 0` has on GitHub, and no other: the
        repository's branches as this clone last fetched them (refs/remotes/origin/*) and the
        pull request's own. A clone of this repository also carries every local branch, unpushed
        work included, and a job that reads the whole history (`gitleaks git`, `git log --all`)
        would read commits GitHub never sees."""
        pushed = {r for r in git("for-each-ref", "--format=%(refname:strip=3)", "refs/remotes/origin",
                                 cwd=self.root).split() if r != "HEAD"}
        head = git("rev-parse", "--abbrev-ref", "HEAD", cwd=self.root)
        keep = pushed | ({head} if head != "HEAD" else set())
        drop = []
        for ref in git("for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes", cwd=self.src).split():
            name = ref.split("/", 3)[3] if ref.startswith("refs/remotes/") else None
            if ref.startswith("refs/heads/") or name is None or name not in keep:
                drop.append(ref)
        if drop:
            subprocess.run(["git", "update-ref", "--no-deref", "--stdin"], cwd=self.src, check=True, text=True,
                           input="".join("delete %s\n" % r for r in drop))
        for name in sorted(keep):
            src = "refs/remotes/origin/" + name
            if name == head:
                git("update-ref", src, sha, cwd=self.src)
            else:
                there = git("rev-parse", "--verify", "--quiet", src, cwd=self.root, check=False)
                if there:
                    git("update-ref", src, there, cwd=self.src)
        git("reflog", "expire", "--expire=now", "--all", cwd=self.src)

    def snapshot(self):
        """A clone of the repository at HEAD with the working tree's changes on top (tracked and
        untracked, staged or not, git-ignored files left out), so that every job sees the tree as
        it is now and a git command in a job finds a repository of its own (a worktree's .git is
        a pointer that a container cannot follow). The changes are read as one git tree
        (ci_local_results.worktree_tree, which leaves the repository's index alone); the same
        tree id is in every cell's fingerprint, so a recorded pass names exactly what it ran on.
        In the clone the changes are left uncommitted and unstaged, as they are here."""
        self.tree = cr.worktree_tree(self.root)
        os.makedirs(os.path.dirname(self.src))
        git("clone", "--quiet", "--local", "--no-checkout", self.root, self.src, cwd=self.root)
        sha = git("rev-parse", "HEAD", cwd=self.root)
        git("checkout", "--quiet", "--detach", sha, cwd=self.src)
        self.prune_refs(sha)
        base = self.base_sha
        if base:
            git("update-ref", "refs/remotes/origin/main", base, cwd=self.src)
        git("read-tree", "-u", "--reset", self.tree, cwd=self.src)
        git("reset", "--quiet", cwd=self.src)
        n = len([p for p in git("diff", "--name-only", "-z", "--no-renames", sha, self.tree,
                                cwd=self.src).split("\0") if p])
        return sha, n


DOCKER_SETTINGS = "~/Library/Group Containers/group.com.docker/settings-store.json"


def rosetta_setting():
    """Docker Desktop's "Use Rosetta for x86_64/amd64 emulation" setting: True, False, or None
    where there is no Docker Desktop settings file (another platform, another engine)."""
    try:
        with open(os.path.expanduser(DOCKER_SETTINGS), encoding="utf-8") as fh:
            v = json.load(fh).get("UseVirtualizationFrameworkRosetta")
    except (OSError, ValueError):
        return None
    return None if v is None else bool(v)


def probe_emulator(name):
    """What runs linux/amd64 containers here: 'Rosetta', 'QEMU', or None when the probe could
    not run. A process under Rosetta has /run/rosetta/rosetta mapped."""
    r = docker("run", "--rm", "--name", name, "--platform", "linux/amd64", "--network", "none", RUNNER_IMAGE,
               "sh", "-c", "if grep -q /run/rosetta/ /proc/self/maps; then echo rosetta; else echo other; fi")
    out = r.stdout.strip().splitlines()[-1:] if r.returncode == 0 else []
    if out == ["rosetta"]:
        return "Rosetta"
    if out == ["other"]:
        return "QEMU"
    return None


# A GitHub-hosted standard Linux runner (ubuntu-24.04, ubuntu-24.04-arm): 4 vCPUs, 16 GB. Each job
# container is capped so: its Rust builds and test runs size their parallelism to what it sees
# (cargo reads the cgroup's CPU quota), as on the runner. Uncapped, a job saw all 18 CPUs of this
# machine and linked 18 test binaries at once, and the linker was killed for memory.
RUNNER_CPUS = 4
RUNNER_MEMORY_GB = 16


def parallel_defaults():
    """(jobs at once, heavy jobs at once) for Docker's memory: about 4 GB a job, and a heavy one
    the whole memory of a runner."""
    r = docker("info", "--format", "{{.MemTotal}} {{.NCPU}}")
    try:
        mem, cpus = r.stdout.split()
        gb = int(mem) / 2 ** 30
        cpus = int(cpus)
    except ValueError:
        gb, cpus = 8, os.cpu_count() or 4
    return max(1, min(cpus, int(gb // 4))), max(1, int(gb // RUNNER_MEMORY_GB))


def free_gb(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize / 2 ** 30


def job_result(statuses):
    if any(s in ("fail", "error") for s in statuses):
        return "failure"
    if any(s == "not-local" for s in statuses):
        return "not-local"
    if statuses and all(s == "skipped" for s in statuses):
        return "skipped"
    return "success"


class Scheduler:
    def __init__(self, run, units, parallel, heavy_parallel):
        self.run = run
        self.units = list(units)
        self.parallel = parallel
        self.heavy_parallel = heavy_parallel
        self.running = {}
        self.ports = set()
        self.done = {}           # id(unit) -> result dict
        self.outputs = {}        # (wf, job id) -> outputs
        self.cv = threading.Condition()
        self.index = 0

    def _job_units(self, wf, job):
        return [u for u in self.units if u.wf == wf and u.job_id == job]

    def _needs_ctx(self, u, names=None):
        ctx = {}
        for n in (u.needs if names is None else names):
            us = self._job_units(u.wf, n)
            statuses = [self.done[id(x)]["status"] for x in us if id(x) in self.done]
            outs = {}
            for x in us:
                outs.update({k: v for k, v in (self.done.get(id(x), {}).get("outputs") or {}).items() if v != ""})
            ctx[n.rsplit("/", 1)[-1] if u.caller and n.startswith(u.caller[0] + "/") else n] = \
                {"result": job_result(statuses), "outputs": outs}
        return ctx

    def _ready(self, u):
        for n in u.needs:
            us = self._job_units(u.wf, n)
            if not us:
                continue
            if any(id(x) not in self.done for x in us):
                return False
        return True

    def finish(self, u, status, detail="", seconds=0.0, outputs=None, log=None, reused=None):
        network = None
        if status in ("fail", "error") and not reused:
            network = cr.network_signs(detail) or (cr.network_signs_in_file(log) if log else None)
        if status == "pass" and not reused:
            self.record(u, outputs or {}, log, seconds)
        with self.cv:
            self.done[id(u)] = {"status": status, "detail": detail, "seconds": seconds,
                                "outputs": outputs or {}, "log": log, "reused": reused, "network": network}
            self.running.pop(id(u), None)
            self.ports -= getattr(u, "_ports", set())
            self.cv.notify_all()
        if reused:
            self.run.say("%-9s %s (PASS in %s)" % ("REUSED", u.uid, reused))
        else:
            label = status.upper() + (" (network?)" if network else "")
            self.run.say("%-9s %s%s" % (label, u.uid, (" - " + detail) if detail else "") +
                         ("  [%s]" % network if network else ""))

    # -- the passes kept between runs
    def reusable(self, u):
        """The recorded PASS cell `u` may reuse, or None. Its fingerprint is taken once, when its
        needs have run (it holds their results and outputs), and kept for recording its pass."""
        run = self.run
        if getattr(run, "records", None) is None or getattr(u, "_no_reuse", False):
            return None
        if getattr(u, "_fp", None) is None:
            try:
                u._fp = cell_fingerprint(run, u, self._needs_ctx(u))
            except Exception as e:     # it runs; its pass is not recorded
                u._fp, u._no_reuse = "", True
                run.say("note: %s has no fingerprint (%s): it runs, and its result is not kept" % (u.uid, e))
                return None
        if not u._fp or run.args.fresh:
            return None
        rec = run.records.load(u._fp)
        if rec is None or rec.get("uid") != u.uid:
            return None
        for a in rec.get("artifacts") or []:
            blob = os.path.join(a.get("dir", ""), _safe(a.get("name", "")) + ".blob")
            if not os.path.isfile(blob) or os.path.getsize(blob) != a.get("size"):
                u._no_reuse = True
                run.say("RERUN     %s: its PASS in %s uploaded %s, which is no longer there" % (
                    u.uid, rec.get("run"), a.get("name")))
                return None
        return rec

    def reuse(self, u, rec):
        """Finish `u` as its recorded PASS, with its outputs and the artifacts it uploaded; False
        when an artifact cannot be brought over (the cell then runs)."""
        run = self.run
        adopted = []
        try:
            for a in rec.get("artifacts") or []:
                blob = os.path.join(a["dir"], _safe(a["name"]) + ".blob")
                if cr.file_digest(blob) != a["sha256"]:
                    raise ValueError("%s changed since it was uploaded" % a["name"])
                if run.store.adopt(a, blob) is None:
                    raise ValueError("an artifact named %s is already in this run" % a["name"])
                adopted.append(a["name"])
        except (OSError, KeyError, ValueError) as e:
            for name in adopted:
                run.store.delete(name)
            u._no_reuse = True
            run.say("RERUN     %s: its PASS in %s cannot be reused (%s)" % (u.uid, rec.get("run"), e))
            return False
        try:
            run.records.touch(u._fp, os.path.basename(run.dir))
        except OSError:
            pass
        self.finish(u, "pass", "PASS in %s" % rec["run"], 0, rec.get("outputs") or {}, rec.get("log"),
                    reused=rec["run"])
        return True

    def record(self, u, outputs, log, seconds):
        """Keep the PASS of `u` for the next run. Not after an interrupt (a pass then is not
        trusted), and not when an output holds the --gh-token value."""
        run = self.run
        fp = getattr(u, "_fp", None)
        if not fp or getattr(run, "records", None) is None or run.stop:
            return
        if run.gh_token and run.gh_token in json.dumps(outputs, default=str):
            return
        backend = getattr(u, "_backend", None)
        arts = []
        store = getattr(run, "store", None)
        if store is not None and backend:
            for m in store.all():
                if m.get("job") == backend:
                    blob = store.blob_path(m["name"])
                    arts.append({"name": m["name"], "mime": m.get("mime"), "size": os.path.getsize(blob),
                                 "digest": m.get("digest"), "sha256": cr.file_digest(blob), "job": backend,
                                 "dir": os.path.abspath(store.dir)})
        now = time.time()
        name = os.path.basename(run.dir)
        try:
            run.records.save(fp, {"uid": u.uid, "run": name, "recorded_at": now, "last_used": now, "last_run": name,
                                  "seconds": round(seconds, 1), "outputs": outputs, "log": log, "artifacts": arts})
            run.recorded.append(fp)
        except OSError as e:
            run.say("warning: the PASS of %s could not be kept for the next run (%s)" % (u.uid, e))

    def decide(self, u):
        """None to run it, or (status, why) when it does not run."""
        if not u.trigger[0]:
            return "skipped", u.trigger[1]
        if u.cls in ("not-local", "gh-token"):
            return "not-local", u.reason
        nctx = self._needs_ctx(u)
        for n, v in nctx.items():
            if v["result"] == "not-local":
                return "not-local", "needs %s, which does not run here" % n
        status = "success"
        if any(v["result"] == "failure" for v in nctx.values()):
            status = "failure"
        cond = u.job.get("if")
        ctx = {"github": u.event_ctx, "needs": nctx, "vars": {}, "inputs": u.inputs or {}, "env": {},
               "matrix": {}, "strategy": {}, "secrets": {}, "runner": {}, "job": {}, "steps": {}}
        if u.caller:
            cjob = self.run.units_by_caller.get((u.wf, u.caller[0])) or {}
            ccond = cjob.get("if")
            if ccond is not None:
                cctx = dict(ctx, needs=self._needs_ctx(u, _needs(cjob)))
                cstatus = "failure" if any(v["result"] == "failure" for v in cctx["needs"].values()) else "success"
                try:
                    if not ex.condition(ccond, cctx, cstatus):
                        return "skipped", "the calling job's condition is false"
                except ex.ExpressionError:
                    pass
        try:
            ok = ex.condition(cond, ctx, status)
        except ex.ExpressionError as e:
            return "error", "cannot evaluate the job's condition: %s" % e
        if not ok:
            if status == "failure":
                return "skipped", "a job it needs failed"
            return "skipped", "its condition is false (%s)" % ex.to_string(cond) if cond else "skipped"
        return None

    def expand(self, u):
        """The cells of a matrix written as an expression, now that its needs have run."""
        nctx = self._needs_ctx(u)
        m = substitute_needs((u.job.get("strategy") or {}).get("matrix"), nctx, u.inputs)
        try:
            m = ex.interpolate_value(m, {"github": u.event_ctx, "needs": nctx, "inputs": u.inputs or {},
                                         "vars": {}, "matrix": {}})
            cells = expand_matrix(m) if isinstance(m, dict) else None
        except (ex.ExpressionError, ValueError) as e:
            return None, str(e)
        if not cells:
            return None, "the matrix expression gives no cells"
        out = []
        for i, cell in enumerate(cells):
            n = Unit(u.wf, u.wf_name, u.job_id, u.job, cell, i)
            n.wf_doc, n.trigger, n.needs, n.event_ctx, n.inputs, n.dynamic_matrix = \
                u.wf_doc, u.trigger, u.needs, u.event_ctx, u.inputs, False
            n.caller = u.caller
            classify(n, self.run.root, self.run.args.gh_token, self.run.args.amd64)
            out.append(n)
        return out, ""

    def start(self, u):
        self.index += 1
        idx = self.index
        u._ports = set(u.resources)
        u._job_label = "%s-%d" % (self.run.token, idx)
        self.ports |= u._ports
        self.running[id(u)] = u
        t = threading.Thread(target=self._run_unit, args=(u, idx), daemon=True)
        t.start()

    def _run_unit(self, u, idx):
        t0 = time.time()
        logdir = os.path.join(self.run.dir, u.wf.rsplit(".", 1)[0])
        os.makedirs(logdir, exist_ok=True)
        logpath = os.path.join(logdir, u.slug + ".log")
        self.run.say("START     %s (%s%s)" % (u.uid, u.cls, ", heavy: " + u.heavy if u.heavy else ""))
        with open(logpath, "w", encoding="utf-8") as fh:
            lk = threading.Lock()

            def log(line):
                line = self.run.redact(line)
                with lk:
                    fh.write(line + "\n")
                    fh.flush()
            log("# %s (%s) on %s, %s" % (u.uid, u.name, u.label, u.cls))
            for i, lab, why in u.skipped_steps:
                log("# skipped step: %s (%s)" % (lab, why))
            try:
                nctx = self._needs_ctx(u)
                # the job id its artifacts carry (the artifacts a recorded pass names)
                u._backend = "native-" + u.slug if u.cls == "native-macos" else "act-%d" % idx
                if u.cls == "native-macos":
                    status, outs = NativeRunner(self.run, u, nctx, log, idx).execute()
                else:
                    jd = JobDocker(self.run, idx).start()
                    try:
                        status, outs = run_act(self.run, u, nctx, log, idx, jd)
                    finally:
                        jd.stop(log)
                st = {"success": "pass", "failure": "fail", "skipped": "skipped"}.get(status, "error")
                detail = "" if st == "pass" else ("act: " + status if st == "error" else "")
                if st != "pass" and getattr(u, "hint", None):
                    detail = (detail + "; " if detail else "") + u.hint
            except Exception as e:  # a runner error is a failed cell, never a crash of the run
                log("ci-local error: %r" % e)
                st, outs, detail = "error", {}, str(e)
        self.finish(u, st, detail, time.time() - t0, outs, logpath)

    def _port_holders(self, resources):
        """[(port, container name, the job label it carries or "")] for each running container that
        publishes one of the host ports."""
        ports = [int(r.split(":", 1)[1]) for r in resources if r.startswith("port:")]
        if not ports:
            return []
        r = docker("ps", "--format", '{{.Names}}\t{{.Label "%s"}}\t{{.Ports}}' % JOB_LABEL)
        holders = []
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) != 3:
                continue
            for p in ports:
                if re.search(r":%d->" % p, parts[2]):
                    holders.append((p, parts[0], parts[1]))
        return holders

    def wait_or_fail(self, u):
        """None when the unit may start; "wait" while a running job of this run holds what it needs
        (it frees it when it ends); else why it can never start: a host port held by a container
        no running job of this run owns (another program's, or one left over), which nothing here
        will free."""
        held = u.resources & self.ports
        if held:
            return "wait", "%s in use by a running job" % ", ".join(resource_name(r) for r in sorted(held))
        running = {getattr(r, "_job_label", None) for r in self.running.values()}
        stuck = []
        for port, name, label in self._port_holders(u.resources):
            if label and label in running:
                return "wait", "host port %d in use by %s, a container of a running job" % (port, name)
            stuck.append("host port %d is held by the container %s%s" % (
                port, name, ", left by an ended job of this run" if label.startswith(self.run.token + "-")
                else " (not a job of this run)"))
        if stuck:
            return "fail", "; ".join(stuck) + ": nothing in this run frees it; remove it, then run this cell again"
        return None

    def go(self):
        pending = list(self.units)
        disk_stop = False
        with self.cv:
            while pending or self.running:
                if self.run.stop:
                    for u in pending:
                        self.done[id(u)] = {"status": "skipped", "detail": "the run was interrupted",
                                            "seconds": 0, "outputs": {}, "log": None}
                    pending = []
                    if not self.running:
                        break
                    self.cv.wait(1)
                    continue
                progressed = False
                for u in list(pending):
                    if not self._ready(u):
                        continue
                    d = self.decide(u)
                    if d is not None:
                        pending.remove(u)
                        self.cv.release()
                        try:
                            self.finish(u, d[0], d[1])
                        finally:
                            self.cv.acquire()
                        progressed = True
                        continue
                    if u.dynamic_matrix and u.cell is None:
                        cells, why = self.expand(u)
                        pending.remove(u)
                        i = self.units.index(u)
                        if cells is None:
                            self.units[i:i + 1] = [u]
                            self.cv.release()
                            try:
                                self.finish(u, "error", "matrix: " + why)
                            finally:
                                self.cv.acquire()
                        else:
                            self.units[i:i + 1] = cells
                            pending += cells
                        progressed = True
                        continue
                    rec = self.reusable(u)
                    if rec is not None:
                        pending.remove(u)
                        self.cv.release()
                        try:
                            if not self.reuse(u, rec):
                                pending.append(u)       # it runs after all
                        finally:
                            self.cv.acquire()
                        progressed = True
                        continue
                    if len(self.running) >= self.parallel:
                        break
                    if u.heavy:
                        if sum(1 for r in self.running.values() if r.heavy) >= self.heavy_parallel:
                            continue
                        if disk_stop or free_gb(self.run.state) < self.run.args.min_free_gb:
                            disk_stop = True
                            pending.remove(u)
                            self.cv.release()
                            try:
                                self.finish(u, "error", "not started: less than %d GB free on disk" % self.run.args.min_free_gb)
                            finally:
                                self.cv.acquire()
                            progressed = True
                            continue
                    verdict = self.wait_or_fail(u)
                    if verdict and verdict[0] == "fail":
                        pending.remove(u)
                        self.cv.release()
                        try:
                            self.finish(u, "error", "not started: " + verdict[1])
                        finally:
                            self.cv.acquire()
                        progressed = True
                        continue
                    if verdict:
                        if not getattr(u, "_waiting", False):
                            u._waiting = True
                            self.cv.release()
                            try:
                                self.run.say("WAIT      %s: %s" % (u.uid, verdict[1]))
                            finally:
                                self.cv.acquire()
                        continue
                    pending.remove(u)
                    self.start(u)
                    progressed = True
                if not progressed:
                    self.cv.wait(2)


SERVICE_ID_REF = re.compile(r"\bjob\s*\.\s*services\s*\.\s*([A-Za-z_][\w-]*)\s*\.\s*id\b")


def substitute_service_ids(value, names):
    """`job.services.<id>.id` inside every ${{ }} read from the environment the first step sets."""
    if isinstance(value, str):
        return ex.EMBED.sub(lambda m: "${{ %s }}" % SERVICE_ID_REF.sub(
            lambda n: "env.%s" % names[n.group(1)] if n.group(1) in names else n.group(0), m.group(1).strip()), value)
    if isinstance(value, list):
        return [substitute_service_ids(v, names) for v in value]
    if isinstance(value, dict):
        return {k: substitute_service_ids(v, names) for k, v in value.items()}
    return value


def service_ids_step(token, index, names):
    prefix = "act-" + act_name_prefix(token, index)
    lines = ["set -euo pipefail",
             "net=$(docker network ls --format '{{.Name}}' | grep -F -- %s | head -n 1)" % _sh_quote(prefix),
             '[ -n "$net" ] || { echo "ci-local: no network of the services of this job" >&2; exit 1; }',
             "aliases=$(for c in $(docker ps -q --filter network=\"$net\"); do "
             "docker inspect -f '{{.Id}}{{range .NetworkSettings.Networks}} {{join .Aliases \" \"}}{{end}}' \"$c\"; done)"]
    for svc, var in sorted(names.items()):
        lines += ["id=$(printf '%%s\\n' \"$aliases\" | awk -v s=%s '{for (i = 2; i <= NF; i++) if ($i == s) {print $1; exit}}')" % _sh_quote(svc),
                  '[ -n "$id" ] || { echo "ci-local: no container for service %s" >&2; exit 1; }' % svc,
                  'echo "%s=$id" >> "$GITHUB_ENV"' % var]
    return {"name": "ci-local: the service containers' ids (job.services.<id>.id), as the runner gives them",
            "shell": "bash", "working-directory": "/", "run": "\n".join(lines)}


GHA_CACHE = re.compile(r"\btype\s*=\s*gha\b")


def strip_gha_cache(step):
    """A buildx cache in GitHub's cache service (`type=gha`) needs that service's token, which
    only GitHub's runner has (here: "invalid token without access controls"); the cache only
    makes a build faster, so the step builds without it: a bake-action's `set` line, or a
    build-push-action's cache-from/cache-to, that names it is left out."""
    act = action_name(step.get("uses"))
    w = step.get("with")
    if not isinstance(w, dict):
        return
    if act == "docker/bake-action" and isinstance(w.get("set"), str):
        w["set"] = "\n".join(l for l in w["set"].split("\n")
                             if not (re.search(r"\.cache-(?:from|to)\s*=", l) and GHA_CACHE.search(l)))
    if act in ("docker/build-push-action", "docker/bake-action"):
        for k in ("cache-from", "cache-to"):
            if isinstance(w.get(k), str) and GHA_CACHE.search(w[k]):
                w[k] = "\n".join(l for l in w[k].split("\n") if not GHA_CACHE.search(l))


def with_runner_temp(value, temp):
    """`runner.temp` inside every ${{ }} of the value replaced by the literal path: act's
    runner.temp is /tmp whatever RUNNER_TEMP says, and a bound job's RUNNER_TEMP is its bound
    directory; a step that writes "$RUNNER_TEMP/x" and an upload of `${{ runner.temp }}/x` must
    name one directory, as on a runner."""
    if isinstance(value, str):
        return ex.EMBED.sub(lambda m: "${{ %s }}" % re.sub(r"\brunner\s*\.\s*temp\b", _lit(temp), m.group(1).strip()), value)
    if isinstance(value, list):
        return [with_runner_temp(v, temp) for v in value]
    if isinstance(value, dict):
        return {k: with_runner_temp(v, temp) for k, v in value.items()}
    return value


def run_act(run, u, needs_ctx, log, idx, jd=None):
    doc, jid = derived_workflow(u, needs_ctx, run.args.event, run.token, idx, "ci-local-linux")
    bind = bool(u.bind) if run.args.bind is None else run.args.bind
    cell = os.path.join(run.dir, "cells", "%d-%s" % (idx, u.slug))
    tmp_volume = tmp = None
    if bind:
        # The job's temporary directory: a volume of its own, mounted in the job container at its
        # path on the Docker host, so that a path under it means the same files to the daemon
        # (a fixture's `docker run -v "$RUNNER_TEMP/tls:..."`). Not a directory of this Mac: the
        # Mac's shared file system cannot hold a file that is open but deleted, which is what a
        # temporary file is (pytest's capture, tempfile.TemporaryFile).
        tmp_volume = "cilocal-%s-%d-tmp" % (run.token, idx)
        r = docker("volume", "create", "--label", "%s=%s" % (RUN_LABEL, run.token), tmp_volume)
        if r.returncode:
            raise RuntimeError("docker volume create %s: %s" % (tmp_volume, r.stderr.strip()))
        tmp = docker("volume", "inspect", "-f", "{{.Mountpoint}}", tmp_volume).stdout.strip()
        doc = with_runner_temp(doc, tmp)
    path = os.path.join(run.dir, "workflows", "%s--%s.yml" % (u.wf.rsplit(".", 1)[0], u.slug))
    dump_workflow(doc, path)
    arch = "linux/amd64" if u.cls == "emulated-amd64" else "linux/arm64"
    ensure_image(arch, run.say)
    backend = "act-%d" % idx
    # The cell's own copy of the tree (an APFS clone where the disk allows it). act copies it into
    # the job container; a job that hands the Docker daemon paths of its tree (docker run -v,
    # Compose) gets it bound at the same path instead, with a temporary directory (TMPDIR) bound
    # likewise, so that such a path means the same files to the daemon, as on a runner. Copying
    # stays the default: the container's own file system is faster, and a shared one cannot
    # hold a file that is open but deleted (a temporary file).
    ws = os.path.join(cell, os.path.basename(run.src))
    clone_tree(run.src, ws)
    # /dev/shm as large as a runner's (a tmpfs of half its memory): Docker's 64 MB default makes
    # Chromium's renderer crash mid-test ("Target page, context or browser has been closed").
    opts = ("--label brutor.ci-local.run=%s --add-host=host.docker.internal:host-gateway --init --cpus %d --memory %dg"
            " --shm-size %dg") % (run.token, RUNNER_CPUS, RUNNER_MEMORY_GB, RUNNER_MEMORY_GB // 2)
    if getattr(run, "dns", None):
        # `.localhost` names resolve to loopback, as on a runner (start_dns)
        opts += " --dns %s" % run.dns
    extra = []
    if bind:
        opts += " -v %s:%s" % (tmp_volume, tmp)
        # $RUNNER_TEMP too: a step that hands the daemon a directory it made there
        # (scripts/tls-test-fixture.sh --dir "$RUNNER_TEMP/...") must find it on the Mac.
        extra = ["--bind", "--env", "TMPDIR=" + tmp, "--env", "RUNNER_TEMP=" + tmp]
        log("# the tree is bound into the job container: %s" % (u.bind or "--bind"))
    if arch == "linux/arm64":
        more_opts, more_args = arm_for_x86_args(u)
        opts += more_opts
        extra += more_args
    if jd is not None:
        opts += jd.container_options()
        extra += jd.act_args()
    argv = ["act", run.args.event, "-C", ws, *extra, "-W", path, "-j", jid, "-e", run.event_path,
            "-P", "ci-local-linux=" + RUNNER_IMAGE, "--pull=false", "--container-architecture", arch,
            "--rm", "--json", "--actor", "ci-local", "--defaultbranch", "main",
            "--action-cache-path", os.path.join(run.state, "act-actions"), "--action-offline-mode",
            "--cache-server-path", os.path.join(run.state, "act-cache"), "--cache-server-port", "0",
            "--env-file", run.empty, "--secret-file", run.empty, "--var-file", run.empty,
            "--input-file", run.empty,
            "--env", "ACTIONS_RESULTS_URL=" + run.server.url("host.docker.internal"),
            "--env", "ACTIONS_RUNTIME_TOKEN=" + run.server.token(backend),
            "--container-options", opts]
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
    if run.gh_token:
        # The values from act's environment, never on a command line or in a file.
        argv += ["-s", "GITHUB_TOKEN"]
        env["GITHUB_TOKEN"] = run.gh_token
        for name in sorted({n for _, _, _, names, _ in u.standin_steps for n in names}):
            argv += ["-s", name]
            env[name] = run.gh_token
    log("$ " + " ".join(a if not a.startswith("ACTIONS_RUNTIME_TOKEN=") else "ACTIONS_RUNTIME_TOKEN=***" for a in argv))
    p = subprocess.Popen(argv, cwd=ws, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    run.children.add(p)
    result = None
    lines = []
    timeout = float(u.job.get("timeout-minutes") or 360) * 60 + 300
    timer = threading.Timer(timeout, lambda: _terminate(p))
    timer.start()
    try:
        for raw in iter(p.stdout.readline, b""):
            text = raw.decode("utf-8", "replace").rstrip("\n")
            try:
                rec = json.loads(text)
            except ValueError:
                log(text)
                continue
            if not isinstance(rec, dict):
                log(text)
                continue
            msg = str(rec.get("msg", "")).rstrip("\n")
            step = rec.get("step") or ""
            if rec.get("jobResult"):
                result = rec["jobResult"]
            stamp = str(rec.get("time", ""))[11:19]
            for m in msg.split("\n"):
                log("%s %s| %s" % (stamp, (step[:40] + " ") if step else "", m))
                lines.append(m)
        p.wait()
    finally:
        timer.cancel()
        run.children.discard(p)
        # This cell's act objects, and the Compose projects its steps started from its tree.
        sweep(act_name_prefix(run.token, idx), None, ws, log)
        # The token lives only in the job container: a file on this Mac's disk that holds it (the
        # cell's tree and temporary directory are the paths the container can write here) is
        # deleted, and the cell fails.
        leaked = purge_token(run, cell)
        if leaked:
            u.hint = "the --gh-token value was written to this Mac's disk (deleted): %s" % ", ".join(leaked[:5])
            log("ci-local: " + u.hint)
        if not run.args.keep_tree:
            shutil.rmtree(cell, ignore_errors=True)
            if tmp_volume:
                docker("volume", "rm", "-f", tmp_volume)
    if u.cls == "emulated-amd64" and any(EMULATION_FAULT.search(m) for m in lines):
        u.hint = "an x86-64 binary crashed under emulation (%s)" % (run.emulator or "unknown emulator")
    if result is None:
        result = "failure" if p.returncode else "success"
    if (getattr(u, "hint", None) or "").startswith("the --gh-token value"):
        result = "failure"
    elif p.returncode and result == "success":
        result = "failure"
    return result, parse_outputs(lines)


def purge_token(run, root):
    """Delete every file under root that holds the --gh-token value; their paths, relative."""
    if not run.gh_token or not os.path.isdir(root):
        return []
    needle, found = run.gh_token.encode(), []
    for dirpath, _, names in os.walk(root):
        for n in names:
            path = os.path.join(dirpath, n)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                with open(path, "rb") as fh:
                    hit = needle in fh.read()
            except OSError:
                continue
            if hit:
                os.remove(path)
                found.append(os.path.relpath(path, root))
    return found


def clone_tree(src, dest):
    """A copy of the tree: copy-on-write clones on APFS (cp -c), a plain copy elsewhere."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    for argv in (["cp", "-cR", src, dest], ["cp", "-R", src, dest]):
        if subprocess.run(argv, capture_output=True).returncode == 0:
            return
        shutil.rmtree(dest, ignore_errors=True)
    raise RuntimeError("cannot copy the tree to %s" % dest)


def prefetch_actions(run, units):
    """Clone every action the selected act jobs use, one at a time, into act's action cache
    (act then runs with --action-offline-mode): parallel act processes never clone one action at
    once, and a run after the first fetches nothing."""
    cache = os.path.join(run.state, "act-actions")
    os.makedirs(cache, exist_ok=True)
    seen = set()
    for u in units:
        if u.cls not in ("act", "emulated-amd64") or not u.trigger[0]:
            continue
        for st in u.job.get("steps") or []:
            uses = st.get("uses") or ""
            if not uses or uses.startswith(("./", "docker://")) or "@" not in uses:
                continue
            repo_path, ref = uses.split("@", 1)
            parts = repo_path.split("/")
            repo = "/".join(parts[:2])
            key = "%s@%s" % (repo.replace("/", "-"), ref)
            if key in seen:
                continue
            seen.add(key)
            dest = os.path.join(cache, key)
            if os.path.isdir(os.path.join(dest, ".git")):
                continue
            run.say("fetching action %s@%s" % (repo, ref[:12]))
            tmp = dest + ".part"
            shutil.rmtree(tmp, ignore_errors=True)
            r = subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
                                "https://github.com/%s" % repo, tmp], capture_output=True, text=True,
                               env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
            if r.returncode == 0:
                r = subprocess.run(["git", "-C", tmp, "checkout", "--quiet", "--detach", ref], capture_output=True, text=True)
            if r.returncode != 0:
                shutil.rmtree(tmp, ignore_errors=True)
                run.say("warning: fetching %s failed (%s); act fetches it itself" % (uses, r.stderr.strip()[:200]))
                continue
            os.replace(tmp, dest)


def summary(run, sched, t_start):
    rows, counts_ = [], {}
    network = []
    for u in sched.units:
        d = sched.done.get(id(u), {"status": "skipped", "detail": "not reached", "seconds": 0})
        kind = "reused" if d.get("reused") else d["status"]
        counts_[kind] = counts_.get(kind, 0) + 1
        note = d["detail"] or ("skips: " + "; ".join(s[1] for s in u.skipped_steps) if u.skipped_steps else "")
        if u.cls == "emulated-amd64" and d["status"] not in ("skipped", "not-local"):
            note = "emulated by %s" % (run.emulator or "an unknown emulator") + ("; " + note if note else "")
        result = "REUSED" if d.get("reused") else d["status"].upper()
        if d.get("network"):
            result += " (network?)"
            note = (note + "; " if note else "") + "the log shows: " + d["network"]
            network.append(u.uid)
        rows.append([u.wf.rsplit(".", 1)[0], u.job_id + ("[%s]" % cell_label(u.cell) if u.cell else ""),
                     u.cls or "", result, "%ds" % d["seconds"] if d["seconds"] else "", note])
    order = {"FAIL": 0, "ERROR": 0, "PASS": 1, "REUSED": 1, "SKIPPED": 2, "NOT-LOCAL": 3}
    rows.sort(key=lambda r: (order.get(r[3].split()[0], 9), r[0], r[1]))
    table = render_table(rows, ["WORKFLOW", "JOB", "CLASS", "RESULT", "TIME", "NOTE"])
    total = time.time() - t_start
    tail = "\n%s in %dm%02ds; logs in %s" % (", ".join("%s %d" % (k, v) for k, v in sorted(counts_.items())),
                                            total // 60, total % 60, run.dir)
    if run.emulator is not None:
        tail += "\nx86-64 emulation: %s" % run.emulator
    if network:
        tail += ("\n%d failed cell%s (network?): these look like an outage: once the network is back, rerun the "
                 "same command; the passes are kept" % (len(network), "" if len(network) == 1 else "s"))
    if counts_.get("fail") or counts_.get("error") or run.stop:
        kept = counts_.get("pass", 0) + counts_.get("reused", 0)
        tail += ("\n%s: to go on from here, run the same command again: %s\n(the %d passes are kept and "
                 "reused while nothing they ran on changes; --fresh runs every cell again)" % (
                     "interrupted" if run.stop else "not every cell passed", resume_command(run), kept))
    table, tail = run.redact(table), run.redact(tail)
    with open(os.path.join(run.dir, "summary.txt"), "w", encoding="utf-8") as fh:
        fh.write(table + tail + "\n")
    rows_json = [dict(u.row(), result=sched.done.get(id(u), {}).get("status"),
                      seconds=round(sched.done.get(id(u), {}).get("seconds", 0), 1),
                      detail=sched.done.get(id(u), {}).get("detail"),
                      log=sched.done.get(id(u), {}).get("log"),
                      reused_from=sched.done.get(id(u), {}).get("reused"),
                      network=sched.done.get(id(u), {}).get("network")) for u in sched.units]
    with open(os.path.join(run.dir, "summary.json"), "w", encoding="utf-8") as fh:
        fh.write(run.redact(json.dumps(rows_json, indent=2)))
    try:
        print("\n" + table + tail)
    except (OSError, ValueError):       # the terminal is gone: summary.txt has it
        pass
    return counts_


# ---------------------------------------------------------------------------
# The command line.

def parse_args(argv):
    p = argparse.ArgumentParser(prog="scripts/ci-local.sh", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("select", nargs="*", metavar="WORKFLOW[/JOB[CELL]]",
                   help="what to run: a workflow (sdk-python), a job (sdk-python/lint), a cell "
                        "(sdk-dotnet/test[macos-15]); several may be given; none: every workflow")
    p.add_argument("--list", action="store_true", help="print the classification table and run nothing")
    p.add_argument("--json", action="store_true", help="with --list: the table as JSON")
    p.add_argument("--event", default="pull_request",
                   choices=["pull_request", "push", "workflow_dispatch", "schedule", "workflow_call"],
                   help="the event the run stands for (default: a pull request to main)")
    p.add_argument("--ref", help="the ref of a push or dispatch (default refs/heads/main), e.g. a tag")
    p.add_argument("--base", default=None,
                   help="the pull request's base commit (default: origin/main, else main, else HEAD)")
    p.add_argument("--paths", action="store_true",
                   help="apply the workflows' paths filters to the files changed since the base, "
                        "as GitHub does (default: every workflow the event triggers runs)")
    p.add_argument("--parallel", type=int, default=None, help="jobs at once (default: Docker's memory / 4 GB)")
    p.add_argument("--heavy-parallel", type=int, default=None,
                   help="Rust builds, image builds and Compose runs at once (default: Docker's memory / 16 GB)")
    p.add_argument("--amd64", action="store_true", help="run every x86-64 Linux job emulated (linux/amd64)")
    p.add_argument("--gh-token", action="store_true",
                   help="give jobs that read the GitHub API the token of `gh auth token` (never printed); "
                        "steps that write to GitHub still never run")
    p.add_argument("--no-needs", action="store_true",
                   help="run only what was selected, not the jobs it needs (their results count as success)")
    p.add_argument("--bind", dest="bind", action="store_true", default=None,
                   help="bind every Linux job's tree into its container (default: only the jobs that "
                        "hand the Docker daemon paths of it)")
    p.add_argument("--no-bind", dest="bind", action="store_false", help="copy every Linux job's tree")
    p.add_argument("--keep-tree", action="store_true",
                   help="keep the run's copy of the tree and the native jobs' workspaces (default: removed at the end)")
    p.add_argument("--fresh", action="store_true",
                   help="reuse no recorded PASS: run every cell (its passes are still recorded for the next run)")
    p.add_argument("--min-free-gb", type=int, default=80, help="start no heavy job below this much free disk")
    p.add_argument("--state-dir", help="where runs, logs and caches go (default: <repo>/.scratch/ci-local)")
    p.add_argument("--remove-run", metavar="ID", action="append", default=[],
                   help="remove every container, network and volume of the ci-local run ID (its label "
                        "brutor.ci-local.run, its names cilocal-ID-* and act-cilocal-ID-*), and run nothing; "
                        "refused while that run holds its lock (repeatable)")
    p.add_argument("--root", default=ROOT, help=argparse.SUPPRESS)
    return p.parse_args(argv)


def resolve_base(root, base):
    for cand in ([base] if base else ["origin/main", "main"]):
        r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", cand + "^{commit}"], cwd=root,
                           capture_output=True, text=True)
        if r.returncode == 0:
            return cand, r.stdout.strip()
    if base:
        raise SystemExit("ci_local: the base %r is not a commit" % base)
    sha = git("rev-parse", "HEAD", cwd=root)
    return "HEAD", sha


def main(argv=None):
    global REPOSITORY
    argv = sys.argv[1:] if argv is None else list(argv)
    args = parse_args(argv)
    root = args.root
    REPOSITORY = repository_of(root)
    sha = git("rev-parse", "HEAD", cwd=root)
    head_ref = git("rev-parse", "--abbrev-ref", "HEAD", cwd=root) or "HEAD"
    base_name, base_sha = resolve_base(root, args.base)
    ref = args.ref or default_ref(args.event)
    changed = None
    if args.paths:
        changed = [p for p in git("diff", "--name-only", base_sha, cwd=root).splitlines() if p]
        changed += [p for p in git("ls-files", "-o", "--exclude-standard", cwd=root).splitlines() if p]
    payload = event_payload(args.event, sha, ref, "main", base_sha, head_ref)
    gctx = github_ctx(args.event, payload, sha, ref, "main", head_ref)
    units = discover(root, args.event, ref, "main", changed, args.gh_token, args.amd64, gctx)
    chosen = select(units, args.select)
    if args.list:
        if args.json:
            print(json.dumps([u.row() for u in chosen], indent=2))
        else:
            print(list_table(chosen, args.event))
        return 0
    todo = chosen if args.no_needs else with_needs(units, chosen)
    if args.no_needs:
        for u in todo:
            u.needs = [n for n in u.needs if any(x.wf == u.wf and x.job_id == n for x in todo)]
    if shutil.which("act") is None or shutil.which("docker") is None:
        raise SystemExit("ci_local: act and docker are needed (brew install act; Docker Desktop)")
    light, heavy = parallel_defaults()
    args.parallel = args.parallel or light
    args.heavy_parallel = args.heavy_parallel or heavy

    if args.remove_run:
        return remove_runs(args.remove_run)

    # The run's lock first: from here on, what the run makes on the Docker daemon is its own, and
    # whatever ends it (the jobs' end, Ctrl-C, SIGTERM, SIGHUP, an error) removes it.
    lock = RunLock.take()
    run = Run(args, todo, token=lock.token)
    run.argv = argv
    lock.describe(run.dir)
    run.server = None
    sched = None

    def on_signal(signum, frame):
        on_interrupt(run, signum)
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, on_signal)
    t_start = time.time()
    try:
        remove_leftovers(run.token, run.say)
        run.base_sha = base_sha
        run.units_by_caller = {}
        for wf in {u.wf for u in todo}:
            doc = load_workflow(os.path.join(root, WORKFLOWS, wf))
            for jid, job in (doc.get("jobs") or {}).items():
                if job.get("uses"):
                    run.units_by_caller[(wf, jid)] = job
        run.say("ci-local run %s (id %s): %d cells, event %s (base %s %s), %d at once, %d heavy" % (
            os.path.basename(run.dir), run.token, len(todo), args.event, base_name, base_sha[:12], args.parallel,
            args.heavy_parallel))
        if args.gh_token:
            r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
            if r.returncode != 0 or not r.stdout.strip():
                raise SystemExit("ci_local: --gh-token: `gh auth token` gives no token")
            run.gh_token = r.stdout.strip()
        sha_, n = run.snapshot()
        run.say("the tree: %s at %s, %d changed files on top (tree %s)" % (run.src, sha_[:12], n, run.tree[:12]))
        run.records = cr.Records(os.path.join(run.state, "results"))
        pruned = run.records.prune()
        if pruned:
            run.say("results: %d recorded passes unused for %d days (or beyond the newest %d) removed" % (
                pruned, cr.KEEP_DAYS, cr.MAX_RECORDS))
        run.fp_base = run_fingerprint(run, sha_, base_sha, ref, head_ref)
        inside = os.path.relpath(os.path.realpath(run.state), os.path.realpath(root))
        if not inside.startswith(os.pardir) and subprocess.run(
                ["git", "check-ignore", "-q", inside], cwd=root).returncode != 0:
            run.say("warning: the state directory %s is in the repository and not git-ignored: its logs are part "
                    "of the tree each run fingerprints, so no recorded PASS can be reused" % run.state)
        if args.fresh:
            run.say("--fresh: no recorded PASS is reused; every cell runs")
        payload = event_payload(args.event, sha, ref, "main", base_sha, head_ref)
        with open(run.event_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        run.store = ArtifactStore(os.path.join(run.dir, "artifacts"))
        run.server = ArtifactServer(run.store).start()
        if not run.stop and any(u.cls in ("act", "emulated-amd64") and u.trigger[0] for u in todo):
            prefetch_actions(run, todo)
            run.dns = start_dns(run)
        if not run.stop and any(u.cls == "emulated-amd64" and u.trigger[0] for u in todo):
            ensure_image("linux/amd64", run.say)
            run.emulator = probe_emulator("cilocal-%s-emulator-probe" % run.token) or "unknown (the probe failed)"
            run.say("x86-64 emulation: %s (Docker Desktop's Rosetta setting: %s)" % (
                run.emulator, {True: "on", False: "off", None: "not found"}[rosetta_setting()]))
        sched = Scheduler(run, todo, args.parallel, args.heavy_parallel)
        sched.go()
    finally:
        terminate_all(run.children)
        removed = remove_run(run.token, run.dir, None)
        run.say("removed what the run made on the Docker daemon: %s" % ", ".join(removed) if removed
                else "nothing of the run is left on the Docker daemon")
        left = run_ids_on_daemon().get(run.token)
        if left:
            # Said exactly; its lock file stays, so the next run removes them at its start.
            run.say("LEFT on the Docker daemon by this run: %s. The next ci-local run removes them at its start; "
                    "`scripts/ci-local.sh --remove-run %s` removes them now" % (", ".join(sorted(left)), run.token))
        lock.release()
        if run.server is not None:
            run.server.stop()
        if not args.keep_tree:
            for d in (os.path.dirname(run.src), os.path.join(run.dir, "native"), os.path.join(run.dir, "cells")):
                shutil.rmtree(d, ignore_errors=True)
    leaked = purge_token(run, run.dir)
    if leaked:
        run.say("the --gh-token value was in %d files of the run (artifacts, workspaces), now deleted: %s" % (
            len(leaked), ", ".join(leaked[:10])))
        # No pass of such a run is reused: which cell wrote it is not known.
        for fp in run.recorded:
            run.records.remove(fp)
        if run.recorded:
            run.say("the %d passes this run recorded are dropped: they run again next time" % len(run.recorded))
    c = summary(run, sched, t_start)
    if leaked:
        return 1
    return 1 if c.get("fail") or c.get("error") or run.stop else 0


if __name__ == "__main__":
    sys.exit(main())
