#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The checks a pull request to this repository must pass before the maintainers can bring it in.

    contribution.py check --repo DIR --base REF --head REF   the pull request's commits (base..head)
    contribution.py carried --body-file FILE                  the pull requests a merged sync carries

This repository is published from the maintainers' repository, which also holds the Enterprise
Edition. A pull request is not merged here: a maintainer imports its commits there, with the
contributor as their author, and the next sync publishes them and closes the pull request as merged
upstream (CONTRIBUTING.md). `check` fails what the import refuses and this repository can see:

- a commit without a `Signed-off-by:` line that names its author, name and address (the DCO);
- a merge commit (the import takes a series of commits, not a merge);
- a commit that carries a `Public-PR:` trailer itself (the import adds it, and the sync closes the pull
  request it names);
- a symbolic link or a submodule (neither is published);
- a new top-level path (each one is placed by the maintainers);
- a path with an `enterprise` directory (the Enterprise Edition is not in this repository);

and it notes, without failing, a file that a tool writes (`.github/contribution.json`: the recorded
API documents, the generated types, the lock the publication writes, ...): the change keeps it, so
that its checks pass here, and the maintainers import the change without it and write it again.

The import refuses more, from what only the maintainers' repository holds (the full layout, the paths
that are never published, a change that conflicts with theirs); the workflow's comment says so.
`carried` prints the numbers of the `Closes #N` lines of a sync pull request's description, one per
line. Standard library only, and git.
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(HERE, "..", "contribution.json")
TRAILER = "Public-PR"
SIGNOFF = "Signed-off-by"
ENTERPRISE_DIRECTORY = "enterprise"
SYMLINK, SUBMODULE = "120000", "160000"
CLOSES = re.compile(r"^\s*Closes #(\d+)\s*$")
PERSON = re.compile(r"^(.*?)\s*<([^<>\s]+)>$")
FORGED = re.compile(r"^\s*%s\s*:" % re.escape(TRAILER), re.I | re.M)


def git(repo, *args, data=None):
    proc = subprocess.run(["git", "-C", repo, *args], input=data, capture_output=True)
    if proc.returncode:
        raise RuntimeError("git %s failed: %s" % (args[0], proc.stderr.decode("utf-8", "replace").strip()[:300]))
    return proc.stdout


def load_generated(path=RULES):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)["generated"]


def generated_entry(path, entries):
    """The entry of `entries` whose glob matches `path`, or None."""
    return next((e for e in entries if fnmatch.fnmatchcase(path, e["glob"])), None)


def enterprise_directory(path):
    """True when a directory of `path` is named `enterprise`."""
    return ENTERPRISE_DIRECTORY in path.split("/")[:-1]


def trailers(message):
    """[(key, value)] of the message's trailer block, as git reads it."""
    out = git(".", "interpret-trailers", "--parse", "--no-divider", data=message.encode("utf-8")).decode("utf-8")
    pairs = []
    for line in out.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            pairs.append((key.strip(), value.strip()))
    return pairs


def dco_problem(commit):
    """Why `commit` (author_name, author_email, message) does not pass the DCO check, or None. One of its
    `Signed-off-by:` lines must name its author: the same name and the same address (case aside)."""
    offs = [v for k, v in trailers(commit["message"]) if k.lower() == SIGNOFF.lower()]
    if not offs:
        return "no Signed-off-by line (sign it off: git commit -s)"
    for value in offs:
        m = PERSON.match(value)
        if m and m.group(1).strip() == commit["author_name"].strip() and \
                m.group(2).lower() == commit["author_email"].strip().lower():
            return None
    return "no Signed-off-by line matches its author %s <%s> (it has: %s)" % (
        commit["author_name"], commit["author_email"], "; ".join(offs))


def read_commits(repo, base, head):
    """The commits of base..head, oldest first, base being the merge base of the two: each a dict
    with sha, parents, author_name, author_email, author_date, message and changes, a list of
    (status, old mode, new mode, old blob, new blob, path) against its first parent."""
    base = git(repo, "merge-base", base, head).decode().strip()
    shas = git(repo, "rev-list", "--reverse", "--topo-order", "%s..%s" % (base, head)).decode().split()
    commits = []
    for sha in shas:
        raw = git(repo, "show", "-s", "--format=%P%x00%an%x00%ae%x00%ad%x00%B", "--date=raw", sha).decode("utf-8")
        parents, name, email, date, message = raw.split("\0", 4)
        parents = parents.split()
        changes = []
        if len(parents) == 1:
            out = git(repo, "diff-tree", "-r", "-z", "--no-renames", "--raw", "--no-commit-id", parents[0], sha)
            fields = out.decode("utf-8").split("\0")
            i = 0
            while i + 1 < len(fields) and fields[i]:
                meta = fields[i].lstrip(":").split()
                changes.append((meta[4], meta[0], meta[1], meta[2], meta[3], fields[i + 1]))
                i += 2
        commits.append({"sha": sha, "parents": parents, "author_name": name, "author_email": email,
                        "author_date": date, "message": message, "changes": changes})
    return base, commits


def commit_problems(commit):
    """What the commit itself fails, whatever it changes."""
    problems = []
    if len(commit["parents"]) != 1:
        problems.append("a merge commit: rebase the pull request onto main instead of merging main into it")
    why = dco_problem(commit)
    if why:
        problems.append(why)
    # anywhere in the message, not only in its trailer block: a line the import's own trailer could
    # join would name the pull request the sync closes
    if any(k.lower() == TRAILER.lower() for k, _ in trailers(commit["message"])) or FORGED.search(commit["message"]):
        problems.append("carries a %s: line; the maintainers' import adds it, take it out" % TRAILER)
    return problems


def check(repo, base, head, entries=None):
    """Every problem of the pull request base..head, as `commit: problem` and `path: problem` lines."""
    entries = load_generated() if entries is None else entries
    merge_base, commits = read_commits(repo, base, head)
    if not commits:
        return ["the pull request holds no commit"]
    tops = set(git(repo, "ls-tree", "--name-only", "-z", merge_base).decode("utf-8").split("\0")) - {""}
    problems = []
    for c in commits:
        problems += ["%s %s: %s" % (c["sha"][:12], c["message"].split("\n", 1)[0][:60], p) for p in commit_problems(c)]
    seen = {}
    for c in commits:
        for status, _old_mode, new_mode, _old, _new, path in c["changes"]:
            seen.setdefault(path, set()).add((status, new_mode))
    for path in sorted(seen):
        statuses = seen[path]
        if any(m in (SYMLINK, SUBMODULE) for _, m in statuses):
            problems.append("%s: a symlink or a submodule, which is never published" % path)
        if path.split("/")[0] not in tops:
            problems.append("%s: a new top-level path; the maintainers place new top-level paths" % path)
        if enterprise_directory(path):
            problems.append("%s: an Enterprise directory; the Enterprise Edition is not in this repository" % path)
    return problems


def generated_changes(repo, base, head, entries=None):
    """[(path, entry)] of the generated files the pull request changes. Not a failure here: the change
    keeps them so that its checks pass; the maintainers import it without them and write them again."""
    entries = load_generated() if entries is None else entries
    _base, commits = read_commits(repo, base, head)
    paths = sorted({c[5] for commit in commits for c in commit["changes"]})
    return [(p, e) for p, e in ((p, generated_entry(p, entries)) for p in paths) if e]


def carried(body):
    """The pull request numbers of the whole `Closes #N` lines of `body`, sorted, each once."""
    return sorted({int(m.group(1)) for m in (CLOSES.match(line) for line in body.splitlines()) if m})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--repo", default=".")
    c.add_argument("--base", required=True)
    c.add_argument("--head", required=True)
    c.add_argument("--rules", default=RULES)
    k = sub.add_parser("carried")
    k.add_argument("--body-file", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "carried":
        with open(a.body_file, encoding="utf-8") as fh:
            for n in carried(fh.read()):
                print(n)
        return 0
    entries = load_generated(a.rules)
    problems = check(a.repo, a.base, a.head, entries)
    for p in problems:
        print("FAIL  " + p)
    for path, e in generated_changes(a.repo, a.base, a.head, entries):
        print("NOTE  %s: a generated file (%s); the maintainers import the change without it and write it "
              "again there: %s" % (path, e["what"], e["regenerate"]))
    print("contribution check: %s" % ("%d problems" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
