"""A small Sigma evaluator for unit tests: applies a rule's detection logic to an event dict.

It covers the parts of the Sigma specification these rules use - field lists and maps, the
contains / startswith / endswith / all / re / windash / wide / base64offset modifiers, and
conditions with and, or, not, parentheses, "1 of", "all of" and wildcards. Matching is
case-insensitive except for regular expressions, as in the specification. Backends (Splunk,
Elastic) do the real work in production; this only proves each rule means what it says.
"""

from __future__ import annotations

import base64
import fnmatch
import re
from typing import Any

DASHES = ["-", "/", "–", "—", "―"]


def _windash(value: str) -> list[str]:
    starts = [i for i, ch in enumerate(value) if ch in "-/" and (i == 0 or value[i - 1].isspace())]
    if not starts:
        return [value]
    out = []
    for dash in DASHES:
        chars = list(value)
        for i in starts:
            chars[i] = dash
        out.append("".join(chars))
    return out


def _base64offset(value: bytes) -> list[str]:
    start, end = (0, 2, 3), (None, -3, -2)
    return [base64.b64encode(b" " * i + value).decode()[start[i]:end[(len(value) + i) % 3]] for i in range(3)]


def _expand(value: Any, modifiers: list[str]) -> list[str]:
    """Turns one rule value into the literal strings to look for, after transform modifiers."""
    values = [str(value)]
    if "windash" in modifiers:
        values = [v for x in values for v in _windash(x)]
    if "base64offset" in modifiers:
        encoding = "utf-16-le" if ("wide" in modifiers or "utf16le" in modifiers) else "utf-8"
        values = [v for x in values for v in _base64offset(x.encode(encoding))]
    return values


def _field_matches(event_value: Any, rule_values: list[Any], modifiers: list[str]) -> bool:
    if event_value is None:
        return any(v is None for v in rule_values)
    text = str(event_value)
    ops = [m for m in modifiers if m in ("contains", "startswith", "endswith", "re")]
    op = ops[0] if ops else "equals"

    def one(rule_value: Any) -> bool:
        if op == "re":
            return re.search(str(rule_value), text) is not None
        for candidate in _expand(rule_value, modifiers):
            # base64 text is case-sensitive; everything else is compared case-insensitively
            a, b = (candidate, text) if "base64offset" in modifiers else (candidate.lower(), text.lower())
            if op == "contains" and a in b:
                return True
            if op == "startswith" and b.startswith(a):
                return True
            if op == "endswith" and b.endswith(a):
                return True
            if op == "equals" and (fnmatch.fnmatchcase(b, a) if any(c in a for c in "*?") else a == b):
                return True
        return False

    results = (one(v) for v in rule_values)
    return all(results) if "all" in modifiers else any(results)


def _selection_matches(selection: Any, event: dict[str, Any]) -> bool:
    if isinstance(selection, list):   # list of maps: OR; list of keywords is not used here
        return any(_selection_matches(s, event) for s in selection)
    for key, value in selection.items():
        field, *modifiers = key.split("|")
        values = value if isinstance(value, list) else [value]
        if not _field_matches(event.get(field), values, modifiers):
            return False
    return True


class _Condition:
    def __init__(self, text: str, results: dict[str, bool]):
        self.tokens = re.findall(r"\(|\)|[A-Za-z0-9_*]+", text)
        self.pos = 0
        self.results = results

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self.expr()
        if self.peek() is not None:
            raise ValueError(f"unexpected {self.peek()!r} in condition")
        return value

    def expr(self) -> bool:
        value = self.term()
        while self.peek() == "or":
            self.take()
            rhs = self.term()
            value = value or rhs
        return value

    def term(self) -> bool:
        value = self.factor()
        while self.peek() == "and":
            self.take()
            rhs = self.factor()
            value = value and rhs
        return value

    def factor(self) -> bool:
        tok = self.take()
        if tok == "not":
            return not self.factor()
        if tok == "(":
            value = self.expr()
            if self.take() != ")":
                raise ValueError("missing )")
            return value
        if tok in ("1", "all", "any") and self.peek() == "of":
            self.take()
            pattern = self.take()
            names = list(self.results) if pattern == "them" else [n for n in self.results if fnmatch.fnmatchcase(n, pattern)]
            if not names:
                raise ValueError(f"no selection matches {pattern!r}")
            hits = [self.results[n] for n in names]
            return all(hits) if tok == "all" else any(hits)
        if tok not in self.results:
            raise ValueError(f"unknown identifier {tok!r}")
        return self.results[tok]


def matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    results = {name: _selection_matches(sel, event) for name, sel in detection.items()}
    conditions = condition if isinstance(condition, list) else [condition]
    return any(_Condition(c, results).parse() for c in conditions)
