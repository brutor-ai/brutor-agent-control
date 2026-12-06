# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The JSON Canonicalization Scheme (RFC 8785), and the digest over it.

A configuration digest is SHA-256 over the canonical form of a JSON value,
so that two servers, a CLI and a test compute the same digest for the same
value whatever order its members were written in:

* object members sorted by their names as UTF-16 code units;
* no whitespace;
* strings as ECMAScript's `JSON.stringify` writes them: `\\b \\t \\n \\f \\r
  \\" \\\\` and the other control characters as `\\u00xx` (lower-case hex), a
  lone surrogate as `\\udxxx`, everything else as itself in UTF-8;
* numbers as ECMAScript's `Number.prototype.toString` writes the IEEE 754
  double (the shortest digits that round-trip, plain between 1e-6 and 1e21,
  else an exponent with an explicit sign);
* `true`, `false`, `null`.

A value JSON cannot hold is refused (`ValueError`): a NaN or an infinity, an
integer beyond 2^53 (it would not survive as a double), a key that is not a
string, a type that is not JSON's.
"""

from __future__ import annotations

import hashlib
from decimal import Decimal
from typing import Any

#: The largest integer every double holds exactly.
MAX_SAFE_INTEGER = 2**53

_ESCAPES = {
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
    '"': '\\"',
    "\\": "\\\\",
}


def _string(value: str) -> str:
    out = ['"']
    for ch in value:
        escaped = _ESCAPES.get(ch)
        if escaped is not None:
            out.append(escaped)
        elif ch < " " or "\ud800" <= ch <= "\udfff":
            # A control character, or a lone surrogate (a str holds a pair as
            # one character, so any surrogate here is alone).
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _number(value: float) -> str:
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("JSON has no NaN or infinity")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # `repr` is the shortest decimal that round-trips, as ECMAScript's is.
    digits_tuple, exponent = Decimal(repr(abs(value))).as_tuple()[1:]
    digits = "".join(str(d) for d in digits_tuple).rstrip("0") or "0"
    stripped = len("".join(str(d) for d in digits_tuple)) - len(digits)
    k = len(digits)
    # value = 0.digits × 10^n
    n = int(exponent) + stripped + k
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        text = f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + text


def _encode(value: Any, out: list) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(f"an integer beyond 2^53 is not a JSON number every reader holds: {value}")
        out.append(str(int(value)))
    elif isinstance(value, float):
        out.append(_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise ValueError(f"a JSON object's member names are strings, not {type(key).__name__}")
        out.append("{")
        for i, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise ValueError(f"not a JSON value: {type(value).__name__}")


def canonical(value: Any) -> str:
    """The RFC 8785 canonical form of `value`."""
    out: list = []
    _encode(value, out)
    return "".join(out)


def canonical_bytes(value: Any) -> bytes:
    """The canonical form as UTF-8 (a lone surrogate is written escaped, so
    the text always encodes)."""
    return canonical(value).encode("utf-8")


def digest(value: Any) -> str:
    """`sha256:<hex>` of the canonical form of `value`."""
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()
