#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The GitHub Actions expression language, for scripts/ci_local.py.

    evaluate("success() && matrix.os == 'macos-15'", contexts)   -> a value
    interpolate("Tests (${{ matrix.python }})", contexts)          -> a string
    condition("runner.os == 'Linux'", contexts, status)            -> True or False

It follows the documented semantics: literals (null, booleans, numbers, 'strings' with ''
escaping), property and index access (a missing property is null), `*` object filters,
`!`, `<` `<=` `>` `>=`, `==` `!=` (loose: values of different types compare as numbers,
strings case-insensitively), `&&` and `||` (they return an operand, not a boolean), and the
functions contains, startsWith, endsWith, format, join, toJSON, fromJSON, hashFiles, success,
always, cancelled and failure. A job or step condition without a status function is
`success() && (<condition>)`.

Standard library only.
"""
import hashlib
import json
import math
import os
import re


class ExpressionError(ValueError):
    pass


_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str>'(?:[^']|'')*')
  | (?P<num>0x[0-9a-fA-F]+|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)
  | (?P<op>&&|\|\||==|!=|<=|>=|[<>!()\[\].,*])
  | (?P<id>[A-Za-z_][A-Za-z0-9_-]*)
""", re.X)


def _tokens(text):
    out, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ExpressionError("unexpected character %r in %r" % (text[pos], text))
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        val = m.group(kind)
        # A sign is part of a number only where an operand starts.
        if kind == "num" and val[0] in "+-" and out and out[-1][0] in ("num", "str", "id") or \
                kind == "num" and val[0] in "+-" and out and out[-1] == ("op", ")"):
            raise ExpressionError("unexpected sign in %r" % text)
        out.append((kind, val))
    return out


class _Filter(list):
    """The result of a `*` filter: an array whose further property access maps over it."""


class _Parser:
    def __init__(self, text, ctx, funcs):
        self.toks = _tokens(text)
        self.i = 0
        self.text = text
        self.ctx = ctx
        self.funcs = funcs

    def peek(self, val=None):
        if self.i >= len(self.toks):
            return None
        t = self.toks[self.i]
        if val is not None and t != ("op", val):
            return None
        return t

    def take(self, val=None):
        t = self.peek(val)
        if t is None:
            raise ExpressionError("expected %r in %r" % (val or "an operand", self.text))
        self.i += 1
        return t

    def parse(self):
        v = self.or_()
        if self.i != len(self.toks):
            raise ExpressionError("unexpected %r in %r" % (self.toks[self.i][1], self.text))
        return v

    def or_(self):
        v = self.and_()
        while self.peek("||"):
            self.take("||")
            r = self.and_()
            v = v if truthy(v) else r
        return v

    def and_(self):
        v = self.eq()
        while self.peek("&&"):
            self.take("&&")
            r = self.eq()
            v = r if truthy(v) else v
        return v

    def eq(self):
        v = self.cmp()
        while self.peek("==") or self.peek("!="):
            op = self.take()[1]
            r = self.cmp()
            v = loose_equal(v, r) if op == "==" else not loose_equal(v, r)
        return v

    def cmp(self):
        v = self.unary()
        while any(self.peek(o) for o in ("<", "<=", ">", ">=")):
            op = self.take()[1]
            r = self.unary()
            v = _compare(v, r, op)
        return v

    def unary(self):
        if self.peek("!"):
            self.take("!")
            return not truthy(self.unary())
        return self.postfix(self.primary())

    def primary(self):
        t = self.take()
        kind, val = t
        if t == ("op", "("):
            v = self.or_()
            self.take(")")
            return v
        if kind == "str":
            return val[1:-1].replace("''", "'")
        if kind == "num":
            return _number(val)
        if kind == "id":
            low = val.lower()
            if low == "null":
                return None
            if low == "true":
                return True
            if low == "false":
                return False
            if self.peek("("):
                self.take("(")
                args = []
                if not self.peek(")"):
                    args.append(self.or_())
                    while self.peek(","):
                        self.take(",")
                        args.append(self.or_())
                self.take(")")
                fn = self.funcs.get(low)
                if fn is None:
                    raise ExpressionError("unknown function %s() in %r" % (val, self.text))
                return fn(*args)
            for k, v in self.ctx.items():
                if k.lower() == low:
                    return v
            raise ExpressionError("unknown context %r in %r" % (val, self.text))
        raise ExpressionError("unexpected %r in %r" % (val, self.text))

    def postfix(self, v):
        while True:
            if self.peek("."):
                self.take(".")
                t = self.take()
                if t == ("op", "*"):
                    v = _star(v)
                elif t[0] == "id":
                    v = _prop(v, t[1])
                else:
                    raise ExpressionError("expected a property name in %r" % self.text)
            elif self.peek("["):
                self.take("[")
                if self.peek("*"):
                    self.take("*")
                    self.take("]")
                    v = _star(v)
                    continue
                key = self.or_()
                self.take("]")
                v = _index(v, key)
            else:
                return v


def _number(val):
    if val.lower().startswith("0x"):
        return int(val, 16)
    f = float(val)
    return int(f) if f.is_integer() and "e" not in val.lower() and "." not in val else f


def _star(v):
    if isinstance(v, dict):
        return _Filter(v.values())
    if isinstance(v, list):
        return _Filter(v)
    return _Filter()


def _prop(v, name):
    if isinstance(v, _Filter):
        out = _Filter()
        for item in v:
            r = _prop(item, name)
            if r is not None:
                out.append(r)
        return out
    if isinstance(v, dict):
        for k, val in v.items():
            if str(k).lower() == name.lower():
                return val
    return None


def _index(v, key):
    if isinstance(v, (list, _Filter)) and isinstance(key, (int, float)) and not isinstance(key, bool):
        k = int(key)
        return v[k] if 0 <= k < len(v) else None
    if isinstance(v, (dict, _Filter)) and isinstance(key, str):
        return _prop(v, key)
    return None


def to_number(v):
    if v is None:
        return 0
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        s = v.strip()
        if s == "":
            return 0
        try:
            return _number(s)
        except ValueError:
            return math.nan
    return math.nan


def loose_equal(a, b):
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return a is b
    if type(a) is type(b) or (a is None and b is None):
        if isinstance(a, str):
            return a.lower() == b.lower()
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    na, nb = to_number(a), to_number(b)
    return na == nb


def _compare(a, b, op):
    if isinstance(a, str) and isinstance(b, str):
        x, y = a.lower(), b.lower()
    else:
        x, y = to_number(a), to_number(b)
        if isinstance(x, float) and math.isnan(x) or isinstance(y, float) and math.isnan(y):
            return False
    return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


def truthy(v):
    if v is None or v is False:
        return False
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return not (v == 0 or (isinstance(v, float) and math.isnan(v)))
    if isinstance(v, str):
        return v != ""
    return True


def to_string(v):
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        if v.is_integer():
            return str(int(v))
        return repr(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, dict):
        return "Object"
    if isinstance(v, list):
        return "Array"
    return str(v)


def _format(fmt, *args):
    out, i = [], 0
    fmt = to_string(fmt)
    while i < len(fmt):
        c = fmt[i]
        if c == "{" and fmt.startswith("{{", i):
            out.append("{")
            i += 2
        elif c == "}" and fmt.startswith("}}", i):
            out.append("}")
            i += 2
        elif c == "{":
            j = fmt.index("}", i)
            n = int(fmt[i + 1:j])
            if n >= len(args):
                raise ExpressionError("format(): no argument {%d}" % n)
            out.append(to_string(args[n]))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _contains(search, item):
    if isinstance(search, list):
        return any(loose_equal(x, item) for x in search)
    return to_string(item).lower() in to_string(search).lower()


def hash_files(root, *patterns):
    """hashFiles(): the sha256 of the sha256 of every matched file, in path order ('' for none)."""
    include, exclude = [], []
    for p in patterns:
        p = to_string(p)
        (exclude if p.startswith("!") else include).append(p.lstrip("!"))
    files = []
    for dirpath, dirnames, names in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for n in names:
            rel = os.path.relpath(os.path.join(dirpath, n), root).replace(os.sep, "/")
            if any(glob_match(p, rel) for p in include) and not any(glob_match(p, rel) for p in exclude):
                files.append(rel)
    if not files:
        return ""
    outer = hashlib.sha256()
    for rel in sorted(files):
        with open(os.path.join(root, rel), "rb") as fh:
            outer.update(hashlib.sha256(fh.read()).digest())
    return outer.hexdigest()


def glob_match(pattern, path):
    """GitHub's glob for paths: `**` any directories, `*` within one segment, `?` one character."""
    rx, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            rx.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            rx.append(".*")
            i += 2
        elif c == "*":
            rx.append("[^/]*")
            i += 1
        elif c == "?":
            rx.append("[^/]")
            i += 1
        elif c == "[":
            j = pattern.find("]", i)
            if j < 0:
                rx.append(re.escape(c))
                i += 1
            else:
                rx.append(pattern[i:j + 1])
                i = j + 1
        else:
            rx.append(re.escape(c))
            i += 1
    return re.fullmatch("".join(rx), path) is not None


def functions(status="success", workspace=None):
    """The functions, with the job's status so far ('success', 'failure' or 'cancelled')."""
    def to_json(v):
        return json.dumps(list(v) if isinstance(v, _Filter) else v, indent=2)

    return {
        "contains": _contains,
        "startswith": lambda a, b: to_string(a).lower().startswith(to_string(b).lower()),
        "endswith": lambda a, b: to_string(a).lower().endswith(to_string(b).lower()),
        "format": _format,
        "join": lambda a, sep=",": to_string(sep).join(to_string(x) for x in a) if isinstance(a, list) else to_string(a),
        "tojson": to_json,
        "fromjson": lambda s: json.loads(to_string(s)),
        "hashfiles": lambda *p: hash_files(workspace or os.getcwd(), *p),
        "success": lambda: status == "success",
        "always": lambda: True,
        "cancelled": lambda: status == "cancelled",
        "failure": lambda: status == "failure",
    }


def evaluate(expr, ctx, status="success", workspace=None):
    return _Parser(expr, ctx, functions(status, workspace)).parse()


EMBED = re.compile(r"\$\{\{(.*?)\}\}", re.S)


def interpolate(text, ctx, status="success", workspace=None):
    """The string with every ${{ expression }} replaced by its value."""
    if not isinstance(text, str):
        return text
    return EMBED.sub(lambda m: to_string(evaluate(m.group(1).strip(), ctx, status, workspace)), text)


def interpolate_value(text, ctx, status="success", workspace=None):
    """A string that is one whole ${{ expression }} gives that expression's value (an array or an
    object stays one); any other string is interpolated."""
    if isinstance(text, str):
        m = EMBED.fullmatch(text.strip())
        if m:
            return evaluate(m.group(1).strip(), ctx, status, workspace)
        return interpolate(text, ctx, status, workspace)
    if isinstance(text, list):
        return [interpolate_value(x, ctx, status, workspace) for x in text]
    if isinstance(text, dict):
        return {k: interpolate_value(v, ctx, status, workspace) for k, v in text.items()}
    return text


STATUS_FUNCS = re.compile(r"\b(success|always|cancelled|failure)\s*\(", re.I)


def condition(cond, ctx, status="success", workspace=None):
    """A job or step `if:` (absent: success())."""
    if cond is None or cond == "":
        return status == "success"
    if isinstance(cond, bool):
        return cond and status == "success"
    text = str(cond).strip()
    m = EMBED.fullmatch(text)
    if m:
        text = m.group(1).strip()
    elif "${{" in text:
        text = "'%s'" % interpolate(text, ctx, status, workspace).replace("'", "''")
    if not STATUS_FUNCS.search(text):
        text = "success() && (%s)" % text
    return truthy(evaluate(text, ctx, status, workspace))
