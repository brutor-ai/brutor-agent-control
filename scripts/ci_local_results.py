#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The results a ci-local run keeps for the next one, for scripts/ci_local.py.

A cell that passes is recorded under <state>/results/<fingerprint>.json, where the fingerprint
is the sha256 of everything that decides the cell's outcome (ci_local.cell_fingerprint lists it).
A later run reuses a recorded PASS whose fingerprint is equal, and runs every other cell: one
that failed, one that never ran, one whose fingerprint differs. Nothing but a PASS is recorded,
so a failure is never carried over.

    tree = worktree_tree(root)            the tree of the working tree as a run sees it
    fp = digest({...})                    a fingerprint
    rec = Records(dir); rec.save(fp, {...}); rec.load(fp); rec.prune()
    network_signs(text)                   the sign of a network outage in a failed cell's log

Records are written atomically (a temporary file in the same folder, renamed into place), so
two runs at once never read or leave half a record. Pruning removes only files this module
writes, by their names: records unused for KEEP_DAYS days, then the least recently used beyond
MAX_RECORDS, and temporary files a killed writer left.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

KEEP_DAYS = 14
MAX_RECORDS = 5000
RECORD_NAME = re.compile(r"^[0-9a-f]{64}\.json$")
TEMP_NAME = re.compile(r"^\.tmp-[0-9a-f]{64}-[A-Za-z0-9_]+$")
TEMP_MAX_AGE = 24 * 3600


def digest(obj):
    """The sha256 of a JSON value, keys sorted: equal values, equal digests."""
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except FileNotFoundError:
        return "missing"
    return h.hexdigest()


def _git(root, *args, env=None):
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.strip()[-500:]))
    return r.stdout.strip()


def worktree_tree(root):
    """The git tree id of the working tree as it is now: the tracked files and every untracked
    file .gitignore does not cover, deletions included. It is read through an index of its own
    (a copy of the repository's, so that unchanged files are not hashed again): the repository's
    index, its staged changes and its working tree are left as they are. Never a stash."""
    index = _git(root, "rev-parse", "--path-format=absolute", "--git-path", "index")
    tmp = tempfile.mkdtemp(prefix="ci-local-index-")
    try:
        own = os.path.join(tmp, "index")
        if os.path.exists(index):
            shutil.copyfile(index, own)
        env = dict(os.environ, GIT_INDEX_FILE=own, GIT_OPTIONAL_LOCKS="0")
        _git(root, "add", "-A", "--", ".", env=env)
        return _git(root, "write-tree", env=env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Records:
    """The recorded passes of a state directory: <dir>/<fingerprint>.json."""

    def __init__(self, directory):
        self.dir = directory

    def path(self, fp):
        if not re.fullmatch(r"[0-9a-f]{64}", fp or ""):
            raise ValueError("not a fingerprint: %r" % (fp,))
        return os.path.join(self.dir, fp + ".json")

    def load(self, fp):
        """The record of `fp`, or None: none, unreadable, or not a pass of this fingerprint."""
        try:
            with open(self.path(fp), encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            return None
        if not isinstance(rec, dict) or rec.get("fingerprint") != fp or rec.get("status") != "pass":
            return None
        return rec

    def save(self, fp, rec):
        """Write the record atomically: a temporary file beside it, flushed, renamed into place."""
        os.makedirs(self.dir, exist_ok=True)
        rec = dict(rec, fingerprint=fp, status="pass")
        fd, tmp = tempfile.mkstemp(prefix=".tmp-%s-" % fp, dir=self.dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(rec, fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path(fp))
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        return self.path(fp)

    def touch(self, fp, run_name):
        """A reuse: the record is used now (pruning keeps what is used)."""
        rec = self.load(fp)
        if rec is not None:
            rec["last_used"] = time.time()
            rec["last_run"] = run_name
            self.save(fp, rec)

    def remove(self, fp):
        try:
            os.unlink(self.path(fp))
        except FileNotFoundError:
            pass

    def prune(self, now=None, keep_days=KEEP_DAYS, max_records=MAX_RECORDS):
        """Remove records unused for keep_days, then the least recently used beyond max_records,
        and temporary files older than a day. Only names this module writes are touched.
        Returns the number of files removed."""
        now = time.time() if now is None else now
        try:
            names = os.listdir(self.dir)
        except FileNotFoundError:
            return 0
        removed = 0
        kept = []
        for n in names:
            p = os.path.join(self.dir, n)
            if TEMP_NAME.match(n):
                try:
                    if now - os.lstat(p).st_mtime > TEMP_MAX_AGE:
                        os.unlink(p)
                        removed += 1
                except FileNotFoundError:
                    pass
                continue
            if not RECORD_NAME.match(n) or os.path.islink(p):
                continue
            rec = self.load(n[:-5])
            used = (rec or {}).get("last_used")
            if not isinstance(used, (int, float)):
                try:
                    used = os.lstat(p).st_mtime
                except FileNotFoundError:
                    continue
            if now - used > keep_days * 86400:
                try:
                    os.unlink(p)
                    removed += 1
                except FileNotFoundError:
                    pass
            else:
                kept.append((used, p))
        kept.sort(reverse=True)
        for _, p in kept[max_records:]:
            try:
                os.unlink(p)
                removed += 1
            except FileNotFoundError:
                pass
        return removed


# The signs of a network outage in a failed cell's log: a name that did not resolve, a network
# that was not there. Only a label (FAIL (network?)): it never turns a failure into a pass, and
# nothing is retried because of it.
NETWORK_SIGNS = re.compile(
    r"lookup [^\s:]*:? no such host"                       # Go (act, docker): lookup <nil>: no such host
    r"|dial tcp: lookup \S+"
    r"|NameResolutionError"                                 # urllib3, pip
    r"|Temporary failure in name resolution"                # glibc EAI_AGAIN
    r"|Name or service not known"                           # glibc EAI_NONAME
    r"|nodename nor servname provided"                      # macOS
    r"|No address associated with hostname"
    r"|Could not resolve host"                              # curl, git
    r"|Couldn't resolve host name"                          # libcurl (cargo)
    r"|Could not resolve hostname"                          # ssh
    r"|failed to lookup address information"                # Rust (rustup, cargo)
    r"|getaddrinfo (?:ENOTFOUND|EAI_AGAIN)"                 # Node (npm)
    r"|\b(?:ENOTFOUND|EAI_AGAIN)\b"
    r"|No such host is known"                               # .NET
    r"|server misbehaving"                                  # Go's resolver
    r"|[Nn]etwork is unreachable",
)


def network_signs(text):
    """The first sign of an outage in the text, or None."""
    m = NETWORK_SIGNS.search(text or "")
    return m.group(0) if m else None


def network_signs_in_file(path, limit=64 << 20):
    """The first sign of an outage in a log file (its last `limit` bytes), or None."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - limit))
            carry = ""
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    return None
                text = carry + chunk.decode("utf-8", "replace")
                sign = network_signs(text)
                if sign:
                    return sign
                carry = text[-256:]         # a sign split across two chunks
    except (OSError, TypeError):
        return None
