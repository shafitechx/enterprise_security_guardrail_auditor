"""Normaliser: python-hcl2 8.2.0 output → internal model (REQUIREMENTS §7.2–§7.3).

Evaluators consume ONLY the types defined here (``Resource``, ``Block``, ``Unresolved``, ``DynamicBlock``,
``JsonEncoded`` and plain Python literals). They never see raw parser output. Every rule below is derived
from the recorded Phase 0 spike (spikes/README.md) and pinned by tests/unit/test_parser_contract.py and
tests/unit/test_normalizer.py.

Value rules (parser value → normalised):
  bool / int / float                    → unchanged
  None (HCL null)                       → Unresolved("null")                         [D13]
  quoted string '"…"'                   → unescaped str; if it contains ${ or %{ → Unresolved("interpolation")
  '${<resource_type>.<name>.<attr>}'    → Unresolved("reference", ref=(type, name, attr))
  '${var.|local.|data.|module.…}' etc.  → Unresolved("reference")
  '${jsonencode(<object>)}'             → JsonEncoded(document) when the re-parse yields an object, else
                                          Unresolved("expression")
  any other '${…}'                      → Unresolved("expression")
  any other bare string                 → Unresolved("unsupported")
  list                                  → list (element-wise)
  dict with __is_block__                → Block (nested block)
  dict without __is_block__             → dict (object; quoted keys unquoted)
  key "dynamic" holding labelled blocks → DynamicBlock(name) entries under attributes["__dynamic__"]

Resource rules (§7.3, D12, D15):
  count literal int 0                   → excluded (not created)
  count literal int ≥ 1                 → existence "yes"
  any other count (expression, "1", …)  → existence "unknown" (count_non_literal)
  for_each present (any value)          → existence "unknown" (for_each)
  duplicate address                     → existence "unknown" (duplicate_address) for every copy
  line                                  → only from the parser's tree metadata; None otherwise (never invented)

Sensitive-data rules (§7.2): ``Unresolved`` never stores expression text. ``raw_block`` is not a dataclass
field (excluded from ``asdict``/``repr``/equality); ``attributes`` is excluded from ``repr``; ``Resource``
refuses pickling and deep-copying.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import InitVar, dataclass, field
from typing import Any, Literal

from hcl2.utils import process_escape_sequences

from app.engine.parser import ParsedDocument, ParseFailure, parse_value_expression

_MARKER_KEYS = frozenset({"__is_block__", "__comments__", "__inline_comments__", "__start_line__", "__end_line__"})
_META_ARGUMENTS = frozenset({"count", "for_each"})
_NON_RESOURCE_ROOTS = frozenset({"var", "local", "data", "module", "each", "count", "self", "path", "terraform"})

# Exact resource attribute reference: ${aws_s3_bucket.logs.id}. Resource types always contain "_".
_RESOURCE_REF = re.compile(r"^([a-z][a-z0-9]*_[a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]*)\.([a-z_][a-z0-9_]*)$")
# Plain traversal such as var.x, local.y.z, data.a.b.c, module.m.out, aws_x.y.z[0]
_TRAVERSAL = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*|\[\d+\])+$")
_JSONENCODE_PREFIX = "${jsonencode("
_JSONENCODE_SUFFIX = ")}"

UnresolvedReason = Literal["reference", "interpolation", "expression", "null", "unsupported"]
Existence = Literal["yes", "unknown"]


@dataclass(frozen=True)
class Unresolved:
    """A value the engine must not guess. Deliberately holds no expression text (it may contain secrets)."""

    reason: UnresolvedReason
    ref: tuple[str, str, str] | None = None  # (resource_type, name, attribute) for exact resource references


@dataclass(frozen=True)
class DynamicBlock:
    """An unexpanded ``dynamic "<name>"`` block. Its content is never evaluated."""

    name: str


@dataclass(frozen=True)
class JsonEncoded:
    """``jsonencode({...})`` whose argument re-parsed to an object (spike item 5). ``document`` is normalised."""

    document: dict[str, Any] = field(repr=False)


class Block(dict):
    """A nested HCL block (e.g. ``ingress { … }``), distinguishable from an attribute-form object."""

    __slots__ = ()

    def __repr__(self) -> str:
        return f"Block({dict.__repr__(self)})"


@dataclass
class Resource:
    type: str
    name: str
    address: str
    attributes: dict[str, Any] = field(repr=False)  # values may hold literal secrets: never in repr/logs
    line: int | None = None
    existence: Existence = "yes"
    existence_reason: str | None = None
    raw: InitVar[dict[str, Any] | None] = None

    def __post_init__(self, raw: dict[str, Any] | None) -> None:
        # Stored outside the dataclass fields: never in asdict(), repr() or comparisons.
        object.__setattr__(self, "_raw_block", raw)

    @property
    def raw_block(self) -> dict[str, Any] | None:
        """In-memory parser output for this block. Evaluators must not use it (architecture test)."""
        return self._raw_block  # type: ignore[attr-defined]

    def __getstate__(self) -> Any:
        raise TypeError("Resource objects are in-memory only and cannot be serialised")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("Resource objects are in-memory only and cannot be serialised")


@dataclass(frozen=True)
class NormalizedDocument:
    resources: list[Resource]
    excluded_addresses: tuple[str, ...] = ()  # literal count = 0 (not created)


# ---------------------------------------------------------------------------------------------- values

def normalize_value(value: Any) -> Any:
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    if value is None:
        return Unresolved("null")
    if isinstance(value, str):
        return _normalize_string(value)
    if isinstance(value, list):
        return [normalize_value(v) for v in value]
    if isinstance(value, dict):
        if value.get("__is_block__") is True:
            return _normalize_body(value, block=True, allow_dynamic=True)
        return _normalize_body(value, block=False, allow_dynamic=False)
    return Unresolved("unsupported")


def _unquote_key(key: str) -> str:
    if len(key) >= 2 and key.startswith('"') and key.endswith('"'):
        return process_escape_sequences(key[1:-1])
    return key


def _normalize_string(s: str) -> Any:
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        raw = s[1:-1]
        if "${" in raw or "%{" in raw:
            return Unresolved("interpolation")
        text = process_escape_sequences(raw)
        if "${" in text or "%{" in text:  # e.g. ${ — treated as a template marker (conservative)
            return Unresolved("interpolation")
        return text
    if s.startswith("${") and s.endswith("}"):
        return _normalize_expression(s)
    return Unresolved("unsupported")


def _normalize_expression(s: str) -> Any:
    if s.startswith(_JSONENCODE_PREFIX) and s.endswith(_JSONENCODE_SUFFIX):
        inner = s[len(_JSONENCODE_PREFIX):-len(_JSONENCODE_SUFFIX)]
        try:
            parsed = parse_value_expression(inner)
        except ParseFailure:
            return Unresolved("expression")
        if isinstance(parsed, dict) and parsed.get("__is_block__") is not True:
            return JsonEncoded(document=_normalize_body(parsed, block=False, allow_dynamic=False))
        return Unresolved("expression")
    inner = s[2:-1].strip()
    m = _RESOURCE_REF.match(inner)
    if m and m.group(1) not in _NON_RESOURCE_ROOTS:
        return Unresolved("reference", ref=(m.group(1), m.group(2), m.group(3)))
    if _TRAVERSAL.match(inner):
        return Unresolved("reference")
    return Unresolved("expression")


def _normalize_dynamic(value: Any) -> list[DynamicBlock] | None:
    """`dynamic` key shape (spike item 7): [{'"ingress"': {...}}]. Returns None if the shape differs."""
    if not isinstance(value, list):
        return None
    out: list[DynamicBlock] = []
    for entry in value:
        if not isinstance(entry, dict):
            return None
        labels = [k for k in entry if k not in _MARKER_KEYS]
        if len(labels) != 1:
            return None
        out.append(DynamicBlock(_unquote_key(labels[0])))
    return out


def _normalize_body(body: dict[str, Any], *, block: bool, allow_dynamic: bool) -> dict[str, Any]:
    out: dict[str, Any] = Block() if block else {}
    for key, value in body.items():
        if key in _MARKER_KEYS:
            continue
        if allow_dynamic and key == "dynamic":
            dyn = _normalize_dynamic(value)
            if dyn is not None:
                out.setdefault("__dynamic__", []).extend(dyn)
                continue
        out[_unquote_key(key)] = normalize_value(value)
    return out


# ------------------------------------------------------------------------------------------- resources

def _existence(body: dict[str, Any]) -> tuple[Existence | Literal["excluded"], str | None]:
    if "for_each" in body:
        return "unknown", "for_each"
    if "count" in body:
        count = body["count"]
        if isinstance(count, int) and not isinstance(count, bool):
            if count == 0:
                return "excluded", "count_zero"
            if count >= 1:
                return "yes", None
        return "unknown", "count_non_literal"
    return "yes", None


def _iter_resource_blocks(data: dict[str, Any]):
    entries = data.get("resource", [])
    if not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for qtype, named in entry.items():
            if not isinstance(named, dict):
                continue
            for qname, body in named.items():
                if qname in _MARKER_KEYS:
                    continue
                yield _unquote_key(qtype), _unquote_key(qname), body


def normalize(parsed: ParsedDocument) -> NormalizedDocument:
    blocks = list(_iter_resource_blocks(parsed.data))
    counts = Counter((t, n) for t, n, _ in blocks)
    resources: list[Resource] = []
    excluded: list[str] = []
    for rtype, rname, body in blocks:
        address = f"{rtype}.{rname}"
        line = parsed.resource_lines.get((rtype, rname))  # None unless the parser supplied it uniquely
        if not isinstance(body, dict):
            resources.append(Resource(rtype, rname, address, {}, line, "unknown", "unsupported_shape", raw=None))
            continue
        if counts[(rtype, rname)] > 1:
            existence, reason = "unknown", "duplicate_address"
        else:
            existence, reason = _existence(body)
        if existence == "excluded":
            excluded.append(address)
            continue
        attrs = _normalize_body({k: v for k, v in body.items() if k not in _META_ARGUMENTS},
                                block=False, allow_dynamic=True)
        resources.append(Resource(rtype, rname, address, attrs, line, existence, reason, raw=body))
    return NormalizedDocument(resources=resources, excluded_addresses=tuple(excluded))
