"""attribute_match (REQUIREMENTS §8.1).

Compare ONE literal attribute of each applicable resource using equals / not_equals / in / not_in.

* literal value matches ``fail_when``     → FAIL
* literal non-match                       → PASS
* unresolved value (§7.4)                 → INCONCLUSIVE (``on_missing`` never applies)
* attribute absent                        → ``on_missing``
* list value: ``quantifier`` any (default) — FAIL if any element matches; all — FAIL if every element matches.
  Undecidable elements follow §7.5 precedence (a literal match still FAILs under "any"; a literal non-match
  still PASSes under "all").

Conservative rules for cases §8.1 does not specify (ARCHITECTURE decisions):
* D14 — no type coercion: a literal of a different type than the configured value (e.g. "true" vs true,
  1 vs true) is undecidable → INCONCLUSIVE.
* D49 — a nested block, object, jsonencode value or a ``dynamic`` block with the attribute's name →
  INCONCLUSIVE (unsupported shape; a dynamic block may define the attribute).
* D50 — an empty list under quantifier "all" → INCONCLUSIVE (no vacuous truth); under "any" → PASS.
* D20 — evidence ``observed_value`` is masked when the attribute name looks secret-bearing.

Evidence (allow-listed): ``{attribute, observed_value}``. Explanations never include observed values.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from app.engine.normalizer import Block, DynamicBlock, Resource, Unresolved
from app.engine.redaction import MASK, is_secret_name
from app.engine.results import Evaluation, ScanContext
from app.schemas.evaluator_params import AttributeMatchParams

_UNDECIDED = object()  # element-level marker: unresolved or type-mismatched


def _kind(value: Any) -> str | None:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return None


def _expected_kinds(params: AttributeMatchParams) -> set[str | None]:
    v = params.fail_when.value
    return {_kind(x) for x in v} if isinstance(v, list) else {_kind(v)}


def _matches(value: Any, params: AttributeMatchParams) -> bool | object:
    """True/False for a comparable literal; _UNDECIDED for unresolved or type-mismatched values."""
    if isinstance(value, Unresolved) or _kind(value) is None:
        return _UNDECIDED
    if _kind(value) not in _expected_kinds(params):
        return _UNDECIDED
    op, target = params.fail_when.operator, params.fail_when.value
    if op == "equals":
        return value == target
    if op == "not_equals":
        return value != target
    members = [t for t in target if _kind(t) == _kind(value)]  # type: ignore[union-attr]
    return (value in members) if op == "in" else (value not in members)


def _safe(value: Any, secret: bool) -> Any:
    if secret:
        return MASK
    if isinstance(value, list):
        return [_safe(v, False) for v in value]
    return value if _kind(value) is not None else None


def _evidence(params: AttributeMatchParams, observed: Any) -> dict[str, Any]:
    secret = is_secret_name(params.attribute)
    return {"attribute": params.attribute, "observed_value": None if observed is None else _safe(observed, secret)}


def _condition(params: AttributeMatchParams) -> str:
    return f"{params.fail_when.operator} {params.fail_when.value!r}"


def _evaluate_one(params: AttributeMatchParams, r: Resource) -> Evaluation:
    attr = params.attribute
    ev = lambda outcome, observed, why: Evaluation(r.address, outcome, _evidence(params, observed), why, r.line)  # noqa: E731

    if attr not in r.attributes:
        dynamic = r.attributes.get("__dynamic__", [])
        if any(isinstance(d, DynamicBlock) and d.name == attr for d in dynamic):
            return ev("INCONCLUSIVE", None, f"{attr} may be defined by an unexpanded dynamic block; not evaluated")
        return ev(params.on_missing, None,
                  f"{attr} is not declared; on_missing = {params.on_missing} applied "
                  "(declared IaC intent rule; see the control description for the rationale)")

    value = r.attributes[attr]
    if isinstance(value, Unresolved):
        return ev("INCONCLUSIVE", None, f"{attr} is unresolved ({value.reason}); value not known statically")
    if isinstance(value, (dict, Block)) or (isinstance(value, list) and any(isinstance(v, (dict, Block)) for v in value)):
        return ev("INCONCLUSIVE", None, f"{attr} is a block/object; unsupported value shape for attribute_match")
    if _kind(value) is None and not isinstance(value, list):
        return ev("INCONCLUSIVE", None, f"{attr} has an unsupported value shape")

    if isinstance(value, list):
        return _evaluate_list(params, r, value, ev)

    m = _matches(value, params)
    if m is _UNDECIDED:
        return ev("INCONCLUSIVE", value, f"{attr} has a literal of a different type than {_condition(params)}; "
                                        "type conversion is not simulated")
    if m:
        return ev("FAIL", value, f"{attr} matches the fail condition ({_condition(params)})")
    return ev("PASS", value, f"{attr} does not match the fail condition ({_condition(params)})")


def _evaluate_list(params: AttributeMatchParams, r: Resource, values: Sequence[Any], ev) -> Evaluation:
    attr, quantifier = params.attribute, params.quantifier
    observed = [v if _kind(v) is not None else None for v in values]
    results = [_matches(v, params) for v in values]
    decided = [x for x in results if x is not _UNDECIDED]
    undecided = len(decided) != len(results)
    cond = f"{_condition(params)}, quantifier {quantifier}"
    if quantifier == "any":
        if any(x is True for x in decided):
            return ev("FAIL", observed, f"an element of {attr} matches the fail condition ({cond})")
        if undecided:
            return ev("INCONCLUSIVE", observed, f"no literal element of {attr} matches, but some elements are "
                                                f"unresolved or of another type ({cond})")
        return ev("PASS", observed, f"no element of {attr} matches the fail condition ({cond})")
    # quantifier == "all"
    if not values:
        return ev("INCONCLUSIVE", observed, f"{attr} is an empty list; 'all' is not decided for an empty list")
    if any(x is False for x in decided):
        return ev("PASS", observed, f"at least one element of {attr} does not match the fail condition ({cond})")
    if undecided:
        return ev("INCONCLUSIVE", observed, f"some elements of {attr} are unresolved or of another type ({cond})")
    return ev("FAIL", observed, f"every element of {attr} matches the fail condition ({cond})")


def evaluate(params: AttributeMatchParams, resources: list[Resource], ctx: ScanContext) -> list[Evaluation]:
    return [_evaluate_one(params, r) for r in resources]
