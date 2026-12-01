# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""scan_nupkg.py against built-up packages: a clean one passes, each kind of build path fails."""

import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan_nupkg  # noqa: E402


def nupkg(tmp_path, files):
    path = str(tmp_path / "p.nupkg")
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return path


CLEAN = {"lib/net8.0/A.dll": b"MZ\x90 just code, a path /_/src/A.cs is mapped", "README.md": "x"}


def test_a_clean_package_passes(tmp_path):
    assert scan_nupkg.scan(nupkg(tmp_path, CLEAN)) == []
    assert scan_nupkg.main(["x", nupkg(tmp_path, CLEAN)]) == 0


def test_a_pdb_path_in_an_assembly_fails(tmp_path):
    bad = {**CLEAN, "lib/net8.0/A.dll": b"MZ\x00 RSDS /Users/<user>/work/A.pdb"}
    problems = scan_nupkg.scan(nupkg(tmp_path, bad))
    assert any("names its PDB" in p for p in problems) and any("/Users/" in p for p in problems)
    assert scan_nupkg.main(["x", nupkg(tmp_path, bad)]) == 1


#: One path for each alternative of BUILD_PATH, each hitting that one only
#: (a hosted runner's work tree outside /home/ is the /runner/ one).
BUILD_MACHINE_PATHS = (
    b"/home/<user>/work/x",
    b"/Users/<user>/x",
    b"/private/var/folders/x",
    b"/opt/actions/runner/_work/x",
    b"C:\\src\\x",
    b"/__w/repo/x",
)


def test_each_build_machine_path_fails(tmp_path):
    for path in BUILD_MACHINE_PATHS:
        assert scan_nupkg.scan(nupkg(tmp_path, {"lib/net8.0/A.dll": b"MZ " + path})), path


def test_every_alternative_of_the_build_path_pattern_is_hit_by_its_own_path():
    alternatives = scan_nupkg.BUILD_PATH.pattern.strip(b"()").split(b"|")
    hit_by = {path: [a for a in alternatives if re.search(a, path)] for path in BUILD_MACHINE_PATHS}
    assert all(len(hits) == 1 for hits in hit_by.values()), hit_by
    assert sorted(h for hits in hit_by.values() for h in hits) == sorted(alternatives)


def test_a_symbol_or_source_file_fails(tmp_path):
    for name in ("lib/net8.0/A.pdb", "A.snupkg", "src/A.cs"):
        assert scan_nupkg.scan(nupkg(tmp_path, {**CLEAN, name: b"x"})), name
