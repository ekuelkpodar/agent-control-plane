"""SCIM filter expressions (RFC 7644 section 3.4.2.2), evaluated over the
resource as it is returned to the client.

Grammar: attribute paths (``userName``, ``name.formatted``, ``emails.value``),
the operators eq ne co sw ew gt ge lt le pr, ``and`` / ``or`` / ``not``,
parentheses, and value filters on multi-valued attributes
(``emails[type eq "work" and value co "@example.com"]``).

Attribute names are case-insensitive. String comparison is case-insensitive,
which is SCIM's default (``caseExact`` false) for the attributes kept here.
An expression over a multi-valued attribute is true if any value matches.
"""

from __future__ import annotations

import re
from typing import Any

MAX_LENGTH = 2000
MAX_DEPTH = 20
_TOKEN = re.compile(r'''\s*(?:
    (?P<string>"(?:[^"\\]|\\.)*")
  | (?P<number>-?\d+(?:\.\d+)?)(?![\w.])
  | (?P<punct>[()\[\]])
  | (?P<word>[A-Za-z_$][\w$:.\-]*)
)''', re.VERBOSE)
_COMPARE = {"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"}


class FilterError(ValueError):
    pass


def _tokens(text: str) -> list[tuple[str, Any]]:
    if len(text) > MAX_LENGTH:
        raise FilterError("filter is too long")
    out, pos = [], 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise FilterError(f"unexpected character at position {pos}")
        pos = m.end()
        if m.group("string") is not None:
            import json

            try:
                out.append(("value", json.loads(m.group("string"))))
            except ValueError as exc:
                raise FilterError("malformed string") from exc
        elif m.group("number") is not None:
            out.append(("value", float(m.group("number"))))
        elif m.group("punct"):
            out.append((m.group("punct"), None))
        else:
            word = m.group("word")
            low = word.lower()
            if low in ("true", "false"):
                out.append(("value", low == "true"))
            elif low == "null":
                out.append(("value", None))
            elif low in ("and", "or", "not", "pr") or low in _COMPARE:
                out.append((low, None))
            else:
                out.append(("attr", word))
    return out


class _Parser:
    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self):
        return self.t[self.i][0] if self.i < len(self.t) else None

    def take(self, kind=None):
        if self.i >= len(self.t) or (kind and self.t[self.i][0] != kind):
            raise FilterError(f"expected {kind or 'more input'}")
        self.i += 1
        return self.t[self.i - 1]

    def expr(self, depth=0):
        if depth > MAX_DEPTH:
            raise FilterError("filter is nested too deeply")
        node = self.term(depth)
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.term(depth))
        return node

    def term(self, depth):
        node = self.factor(depth)
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.factor(depth))
        return node

    def factor(self, depth):
        kind = self.peek()
        if kind == "not":
            self.take()
            self.take("(")
            node = self.expr(depth + 1)
            self.take(")")
            return ("not", node)
        if kind == "(":
            self.take()
            node = self.expr(depth + 1)
            self.take(")")
            return node
        path = self.take("attr")[1]
        if self.peek() == "[":
            self.take()
            inner = self.expr(depth + 1)
            self.take("]")
            return ("each", path, inner)
        op = self.take()[0]
        if op == "pr":
            return ("pr", path)
        if op not in _COMPARE:
            raise FilterError(f"unknown operator after {path!r}")
        return (op, path, self.take("value")[1])


def parse(text: str):
    parser = _Parser(_tokens(text))
    if not parser.t:
        raise FilterError("empty filter")
    tree = parser.expr()
    if parser.i != len(parser.t):
        raise FilterError("unexpected input after the expression")
    return tree


def _values(resource: Any, path: str) -> list[Any]:
    """Every value at ``path``; multi-valued attributes fan out."""
    # A fully qualified name (urn:...:User:userName) addresses the core attribute.
    if path.lower().startswith("urn:"):
        path = path.rsplit(":", 1)[-1]
    current = [resource]
    for part in path.split("."):
        nxt = []
        for item in current:
            if isinstance(item, dict):
                for key, value in item.items():
                    if key.lower() == part.lower():
                        nxt.extend(value if isinstance(value, list) else [value])
        current = nxt
    return current


def _compare(op: str, actual: Any, wanted: Any) -> bool:
    if isinstance(actual, str) and isinstance(wanted, str):
        a, w = actual.lower(), wanted.lower()
    elif isinstance(actual, bool) or isinstance(wanted, bool) or actual is None or wanted is None:
        return (actual == wanted) if op == "eq" else (actual != wanted) if op == "ne" else False
    elif isinstance(actual, (int, float)) and isinstance(wanted, (int, float)):
        a, w = float(actual), float(wanted)
    else:
        return op == "ne"
    if op == "eq":
        return a == w
    if op == "ne":
        return a != w
    if op in ("co", "sw", "ew"):
        if not isinstance(a, str):
            return False
        return (w in a) if op == "co" else a.startswith(w) if op == "sw" else a.endswith(w)
    return {"gt": a > w, "ge": a >= w, "lt": a < w, "le": a <= w}[op]


def matches(tree, resource: Any) -> bool:
    kind = tree[0]
    if kind == "and":
        return matches(tree[1], resource) and matches(tree[2], resource)
    if kind == "or":
        return matches(tree[1], resource) or matches(tree[2], resource)
    if kind == "not":
        return not matches(tree[1], resource)
    if kind == "each":
        return any(matches(tree[2], v) for v in _values(resource, tree[1]) if isinstance(v, dict))
    if kind == "pr":
        return any(v not in (None, "", [], {}) for v in _values(resource, tree[1]))
    values = _values(resource, tree[1])
    if kind == "ne":
        # "not equal" holds when no value equals it (including when there is none).
        return all(_compare("ne", v, tree[2]) for v in values)
    return any(_compare(kind, v, tree[2]) for v in values)
