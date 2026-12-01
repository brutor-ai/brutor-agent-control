# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The paths of a dropped-parameters list (a model's, a provider's, a catalog entry's).

A path names a field of the chat request body the gateway removes before the request is
sent. The grammar is the gateway's (``services/llm_adapter/drop_paths.rs`` in the core),
and both sides refuse what it does not produce::

    path    = segment *( "." segment )
    segment = key [ "[*]" ]
    key     = 1*( ALPHA / DIGIT / "_" / "-" )

* ``logit_bias`` removes the top-level field ``logit_bias``;
* ``metadata.trace`` removes ``trace`` from the object ``metadata``;
* ``tools[*].input_examples`` removes ``input_examples`` from every element of the array
  ``tools``.

The last segment is a key (removing every element of an array is removing the array: name
it). A path is at most 256 characters and 16 segments. A path that names nothing in a given
request removes nothing.
"""

from __future__ import annotations

import re
from typing import Annotated, List, Optional

from pydantic import AfterValidator

MAX_PATH_LENGTH = 256
MAX_SEGMENTS = 16

_SEGMENT = re.compile(r"[A-Za-z0-9_-]+(\[\*\])?")


def path_problem(path: object) -> Optional[str]:
    """Why ``path`` is not a dropped-parameter path; ``None`` when it is one."""
    if not isinstance(path, str):
        return "a path is a string"
    if not path:
        return "a path is not empty"
    if len(path) > MAX_PATH_LENGTH:
        return f"a path is at most {MAX_PATH_LENGTH} characters"
    segments = path.split(".")
    if len(segments) > MAX_SEGMENTS:
        return f"a path has at most {MAX_SEGMENTS} segments"
    for segment in segments:
        if not _SEGMENT.fullmatch(segment):
            return (
                f"'{segment}' is not a segment: a segment is a key of letters, digits, "
                "'_' and '-', optionally followed by '[*]' (every element of an array)"
            )
    if segments[-1].endswith("[*]"):
        return "the last segment is a key: to remove a whole array, name the array"
    return None


def validate_drop_param_paths(paths: Optional[List[str]]) -> Optional[List[str]]:
    """Refuse a list with a path the gateway cannot apply, naming the path."""
    if paths is None:
        return None
    for path in paths:
        problem = path_problem(path)
        if problem is not None:
            raise ValueError(f"'{path}' is not a dropped-parameter path: {problem}")
    return paths


DropParamPaths = Annotated[List[str], AfterValidator(validate_drop_param_paths)]
"""A dropped-parameters list: every entry a path of the grammar above."""
