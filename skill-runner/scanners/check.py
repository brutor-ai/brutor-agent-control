# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The image's check of an installed scanner, run by its build (skill-runner/Dockerfile):

    <environment>/bin/python3 -I -B check.py <scanner>            exits 1 with the reason
    <environment>/bin/python3 -I -B check.py <scanner> --print    prints what the scan reports

A scanner is installed without the packages of <scanner>/left-out.txt. That must change no result,
and a package that is missing can do so without an error: a scanner that finds an optional one
absent goes on and reports less. So the build stops unless

* every package a package of the environment declares is installed or on that list, and none on the
  list is installed (a new version that needs something more is seen here);
* a scan of check/skill, with the runner's own arguments (src/scan.rs, src/scan_skillspector.rs;
  tests/scanner_check.rs holds the two equal), reports exactly the rules of check/expected.json;
* and that scan does not once try to import a package that was left out.

Run it without a network, as the runner scans.
"""
import importlib.metadata as metadata
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "check", "skill")
SCANNERS = {
    "cisco-skill-scanner": ("skill_scanner.cli.cli", ["scan", "--format", "json"], {}),
    "skillspector": ("skillspector.cli", ["scan", "--format", "json", "--no-llm", "--fail-on-incomplete", "--"],
                     {"SKILLSPECTOR_OSV_TIMEOUT": "0"}),
}
# Where the module's name is not the package's.
MODULES = {"python-dateutil": "dateutil", "python-multipart": "python_multipart", "opentelemetry-api": "opentelemetry"}
# Runs a module as `python3 -m` does and writes the name of everything it tries to import, found or not.
TRACED = """
import runpy, sys
out, module = sys.argv[1:3]
tried = open(out, "w")
sys.addaudithook(lambda event, args: event == "import" and tried.write(args[0] + chr(10)))
sys.argv = [module] + sys.argv[3:]
try:
    runpy.run_module(module, run_name="__main__", alter_sys=True)
finally:
    tried.flush()
"""


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def left_out(scanner):
    with open(os.path.join(HERE, scanner, "left-out.txt"), encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip() and not line.startswith("#")}


def package_problems(left, distributions):
    """What is wrong with the packages: `distributions` is {name: [requirement text]}."""
    from packaging.requirements import Requirement
    problems = ["%s is on the list and installed" % n for n in sorted(left & set(distributions))]
    todo, seen = [(name, "") for name in sorted(distributions)], set()
    while todo:
        name, extra = todo.pop()
        if (name, extra) in seen or name not in distributions:
            continue
        seen.add((name, extra))
        for text in distributions[name]:
            need = Requirement(text)
            if need.marker and not need.marker.evaluate({"extra": extra}):
                continue
            wanted = canonical(need.name)
            if wanted not in distributions and wanted not in left:
                problems.append("%s needs %s, which is neither installed nor on the list" % (name, wanted))
            todo += [(wanted, e) for e in need.extras]
    return problems


def scan(scanner):
    """The rules one scan of the sample reports, and the modules it tried to import."""
    module, args, extra = SCANNERS[scanner]
    with tempfile.TemporaryDirectory() as home:
        tried = os.path.join(home, "tried")
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "NO_COLOR": "1", "TERM": "dumb",
               "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1", "HOME": home, "TMPDIR": home, **extra}
        done = subprocess.run([sys.executable, "-I", "-B", "-c", TRACED, tried, module, *args, SKILL],
                              cwd=SKILL, env=env, capture_output=True, text=True, timeout=300)
        try:
            report = json.loads(done.stdout)
        except ValueError:
            sys.exit("%s gave no report (exit %d): %s" % (scanner, done.returncode, done.stderr[-2000:]))
        with open(tried, encoding="utf-8") as f:
            names = {line.split(".")[0].strip() for line in f}
    if scanner == "skillspector":
        rules = [i["id"] for i in report["issues"]]
    else:
        rules = [i["rule_id"] for i in report["findings"]]
    return sorted(set(rules)), names


def main():
    scanner = sys.argv[1]
    left = left_out(scanner)
    rules, tried = scan(scanner)
    if "--print" in sys.argv:
        print(json.dumps(rules))
        return
    installed = {canonical(d.metadata["Name"]): d.requires or [] for d in metadata.distributions()}
    problems = package_problems(left, installed)
    with open(os.path.join(HERE, "check", "expected.json"), encoding="utf-8") as f:
        expected = json.load(f)[scanner]
    if rules != expected:
        problems.append("the sample reports %s, not %s" % (rules, expected))
    problems += ["the scan tried to import %s, which was left out" % n for n in sorted(left)
                 if MODULES.get(n, n.replace("-", "_")) in tried]
    if problems:
        sys.exit("%s: %s" % (scanner, "\n".join(problems)))
    print("%s: %d packages, %d left out, %d rules reported as expected" % (
        scanner, len(installed), len(left), len(rules)))


if __name__ == "__main__":
    main()
