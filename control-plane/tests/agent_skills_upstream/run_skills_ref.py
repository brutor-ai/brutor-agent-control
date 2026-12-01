# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Run the upstream reference validator on skill directories, in its own interpreter.

    <isolated python> -I run_skills_ref.py <skills-ref src> <skill dir>...
    <isolated python> -I run_skills_ref.py <skills-ref src> --properties <skill dir>...

Prints one JSON object: each directory's list of errors (empty: valid), as
`skills_ref.validator.validate` gives them; with `--properties`, the
properties `skills_ref.parser.read_properties` reads (or {"error": ...}). Run with `-I` from this
directory (never from the upstream checkout), so nothing but the pinned
source and its pinned dependencies is imported.
"""

import json
import sys
from pathlib import Path


def main() -> None:
    src, args = sys.argv[1], sys.argv[2:]
    sys.path.insert(0, src)
    from skills_ref.parser import read_properties  # noqa: PLC0415 — from the pinned source only
    from skills_ref.validator import validate  # noqa: PLC0415

    if args and args[0] == "--properties":
        out = {}
        for d in args[1:]:
            try:
                out[d] = read_properties(Path(d)).to_dict()
            except Exception as e:  # noqa: BLE001 — reported, the caller judges
                out[d] = {"error": str(e)}
        print(json.dumps(out))
        return
    print(json.dumps({d: validate(Path(d)) for d in args}))


if __name__ == "__main__":
    main()
