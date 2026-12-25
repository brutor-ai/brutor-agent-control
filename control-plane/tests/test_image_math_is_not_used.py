# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The product never calls Pillow's ImageMath.

CVE-2026-137940: an integer division in ImageMath ends the process on a crafted
image, and Pillow has no fixed release yet. Nothing here may use it, so that a
picture somebody uploads cannot reach it.
"""

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = [ROOT / "app", ROOT / "enterprise" / "brutor_enterprise"]


def names_image_math(source: str) -> bool:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            if "ImageMath" in (node.module or "") or any(a.name == "ImageMath" for a in node.names):
                return True
        elif isinstance(node, ast.Import):
            if any("ImageMath" in alias.name for alias in node.names):
                return True
        elif isinstance(node, ast.Attribute) and node.attr == "ImageMath":
            return True
        elif isinstance(node, ast.Constant) and node.value == "PIL.ImageMath":
            return True
    return False


@pytest.mark.parametrize(
    "source",
    [
        "from PIL import Image, ImageMath",
        "import PIL.ImageMath",
        "from PIL.ImageMath import lambda_eval",
        "import PIL\nPIL.ImageMath.lambda_eval",
        "import importlib\nimportlib.import_module('PIL.ImageMath')",
    ],
)
def test_the_check_finds_a_use(source):
    assert names_image_math(source)


def test_the_product_never_uses_image_math():
    files = [f for package in PACKAGES if package.is_dir() for f in package.rglob("*.py")]
    assert len(files) > 100
    assert [str(f.relative_to(ROOT)) for f in files if names_image_math(f.read_text("utf-8"))] == []
