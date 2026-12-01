#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Writes env_registry.json from the SDK's environment registry (brutor.auth._env).

python scripts/env_registry.py            write the file
python scripts/env_registry.py --check    exit 1 when the file differs
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brutor.auth._env import registry_json

TARGET = Path(__file__).resolve().parents[1] / "env_registry.json"


def main(argv: list[str]) -> int:
    expected = registry_json()
    if "--check" in argv:
        current = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
        if current != expected:
            print(f"{TARGET.name} differs from the registry: run scripts/env_registry.py")
            return 1
        print(f"{TARGET.name}: equal to the registry")
        return 0
    TARGET.write_text(expected, encoding="utf-8")
    print(f"wrote {TARGET.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
