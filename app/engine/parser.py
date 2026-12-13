"""python-hcl2 wrapper (pinned 8.2.0, see spikes/README.md) with sanitised errors.

Rules (REQUIREMENTS §7.2, §15):
* Uploaded Terraform is only parsed (lark grammar); it is never executed.
* Parser exception text contains source fragments (spike 13_syntax_error), so it is NEVER surfaced,
  logged or chained. ``ParseFailure`` carries only a fixed message plus optional line/column numbers,
  and is raised outside the ``except`` block so neither ``__cause__`` nor ``__context__`` references
  the original parser exception.
* The returned ``ParsedDocument`` holds parser output in memory only; it has no serialisation helpers
  and its repr hides the data.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import hcl2
from hcl2 import SerializationOptions

# Decision D10: comments are not needed for normalisation (the secret scan reads raw source instead);
# heredocs become plain quoted strings so they share the quoted-string rules.
PARSE_OPTIONS = SerializationOptions(with_comments=False, preserve_heredocs=False)

GENERIC_PARSE_MESSAGE = "HCL syntax error"


class ParseFailure(Exception):
    """Sanitised parse failure. ``str()`` never contains source text."""

    def __init__(self, line: int | None = None, column: int | None = None) -> None:
        self.line = line if isinstance(line, int) and line > 0 else None
        self.column = column if isinstance(column, int) and column > 0 else None
        if self.line is not None and self.column is not None:
            message = f"{GENERIC_PARSE_MESSAGE} at line {self.line}, column {self.column}"
        elif self.line is not None:
            message = f"{GENERIC_PARSE_MESSAGE} at line {self.line}"
        else:
            message = GENERIC_PARSE_MESSAGE
        self.message = message
        super().__init__(message)

    def __repr__(self) -> str:
        return f"ParseFailure({self.message!r})"


@dataclass(frozen=True)
class ParsedDocument:
    """Raw parser output (in-memory only) plus a resource line map built from the lark tree.

    ``resource_lines`` maps (type, name) → start line, or None when the address is duplicated or
    could not be mapped (spike item 10: ``with_meta`` is a no-op in python-hcl2 8.2.0).
    """

    data: dict[str, Any] = field(repr=False)
    resource_lines: dict[tuple[str, str], int | None] = field(default_factory=dict)


def parse_hcl(text: str) -> ParsedDocument:
    """Parse HCL text. Raises ``ParseFailure`` (sanitised) on any parser error."""
    failure: ParseFailure | None = None
    data: dict[str, Any] | None = None
    try:
        data = hcl2.loads(text, serialization_options=PARSE_OPTIONS)
    except Exception as exc:  # noqa: BLE001 — any parser error (incl. RecursionError) is sanitised
        failure = ParseFailure(getattr(exc, "line", None), getattr(exc, "column", None))
        del exc
    if failure is not None:
        raise failure  # raised outside the except block: no __context__ / __cause__ to the parser error
    if not isinstance(data, dict):  # pragma: no cover - defensive; parser always returns a dict
        raise ParseFailure()
    return ParsedDocument(data=data, resource_lines=_resource_lines(text))


def parse_value_expression(expression: str) -> Any:
    """Parse a single HCL value expression via ``tmp = <expression>`` (spike item 5, jsonencode re-parse).

    Returns the raw parser value for ``tmp``. Raises a sanitised ``ParseFailure`` (no position, since the
    position would refer to the synthetic document) on any error or unexpected shape.
    """
    failure = False
    value: Any = None
    try:
        parsed = hcl2.loads("tmp = " + expression, serialization_options=PARSE_OPTIONS)
        if isinstance(parsed, dict) and set(parsed) == {"tmp"}:
            value = parsed["tmp"]
        else:
            failure = True
    except Exception:  # noqa: BLE001 — sanitised below
        failure = True
    if failure:
        raise ParseFailure()
    return value


def _token_text(tree: Any) -> str:
    return "".join(str(tok) for tok in tree.scan_values(lambda _v: True))


def _resource_lines(text: str) -> dict[tuple[str, str], int | None]:
    """Map top-level ``resource "type" "name"`` blocks to their start line via lark tree metadata."""
    try:
        tree = hcl2.parses_to_tree(text)
    except Exception:  # noqa: BLE001 — line numbers are best effort; null is allowed (§7.2)
        return {}
    found: list[tuple[tuple[str, str], int | None]] = []
    bodies = [c for c in tree.children if getattr(c, "data", None) == "body"]
    for body in bodies:
        for node in body.children:
            if getattr(node, "data", None) != "block":
                continue
            parts = [c for c in node.children if getattr(c, "data", None) in ("identifier", "string")]
            if len(parts) != 3 or _token_text(parts[0]) != "resource":
                continue
            rtype = _token_text(parts[1]).strip().strip('"')
            rname = _token_text(parts[2]).strip().strip('"')
            line = getattr(node.meta, "line", None) if not getattr(node.meta, "empty", True) else None
            found.append(((rtype, rname), line))
    counts = Counter(key for key, _ in found)
    return {key: (line if counts[key] == 1 else None) for key, line in found}
