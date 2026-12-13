"""related_resource — anchor/companion contract (REQUIREMENTS §8.5; design ARCHITECTURE §4.5).

Every ``anchor_type`` resource is evaluated exactly once (the runner's existence guard covers anchors whose own
existence is unknown). Companion resources are supporting evidence only and never produce results.

Association (never guessed):
* ``bucket = aws_s3_bucket.<name>.id|.bucket`` with ``<name>`` an anchor in the file  → matched by reference;
* ``bucket = aws_s3_bucket.<name>.<attr>`` with ``<name>`` not in the file           → ignored (B12);
* ``bucket = "<literal>"`` equal to exactly one anchor's literal ``bucket``           → matched by literal;
  equal to several anchors' literal names                                            → ambiguous (D81);
  equal to none                                                                     → orphan literal;
* anything else (var/local/module/data refs, interpolation, null, missing, other attributes of an in-file
  anchor, D80)                                                                      → unresolved companion.
A companion with unknown existence (non-literal count, for_each) that is matched flags its anchor; one that is
not matched is an unresolved companion.

Per anchor: declarations = inline check (if declared) + one check per matched companion type
(> 1 matched of a type → INCONCLUSIVE "conflicting configuration"). None → ``on_missing``. Otherwise §7.5
precedence. File-wide uncertainty (unresolved companion; orphan literal for a nameless anchor) turns a PASS
or an ``on_missing`` result into INCONCLUSIVE; a declared FAIL stays FAIL.

Evidence (allow-listed): ``{anchor, declarations: [{source, kind, attribute, outcome, observed_value}]}``.
``observed_value`` is only ever a value from the configured ``values`` list, a bool, or null.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from app.engine.normalizer import Block, DynamicBlock, Resource, Unresolved
from app.engine.results import Evaluation, ScanContext, precedence
from app.schemas.evaluator_params import RelatedResourceParams

REF_ATTRIBUTES = ("id", "bucket")
NAME_ATTRIBUTE = "bucket"
CONFLICT = "conflicting configuration"
ORPHAN_MESSAGE = "companion with literal name may belong to this bucket"


def result_types(params: RelatedResourceParams, resource_types: tuple[str, ...]) -> set[str]:
    """Only anchors produce results, so only anchors get the runner's existence guard."""
    return {params.anchor_type}


@dataclass
class _Decl:
    source: str
    kind: str
    attribute: str | None
    outcome: str
    observed_value: Any
    reason: str

    def evidence(self) -> dict[str, Any]:
        return {"source": self.source, "kind": self.kind, "attribute": self.attribute,
                "outcome": self.outcome, "observed_value": self.observed_value}


@dataclass
class _AnchorState:
    matched: dict[str, list[Resource]] = field(default_factory=lambda: defaultdict(list))
    flags: list[str] = field(default_factory=list)  # reasons that force INCONCLUSIVE unless FAIL


def _literal_name(r: Resource) -> str | None:
    value = r.attributes.get(NAME_ATTRIBUTE)
    return value if isinstance(value, str) else None


# ----------------------------------------------------------------------------- check kinds

def _value_in_fails(source: str, check: Any, attrs: dict[str, Any]) -> _Decl:
    attr = check.attribute
    if attr not in attrs:
        return _Decl(source, check.kind, attr, "INCONCLUSIVE", None, f"{attr} is missing in {source}")
    value = attrs[attr]
    if isinstance(value, Unresolved):
        return _Decl(source, check.kind, attr, "INCONCLUSIVE", None, f"{attr} in {source} is unresolved ({value.reason})")
    if not isinstance(value, str):  # bool/number/block/list: no type coercion (D14)
        return _Decl(source, check.kind, attr, "INCONCLUSIVE", None, f"{attr} in {source} is not a string literal")
    if value in check.values:
        return _Decl(source, check.kind, attr, "FAIL", value, f"{attr} in {source} is one of the failing values")
    return _Decl(source, check.kind, attr, "PASS", None, f"{attr} in {source} is not one of the failing values")


def _all_true(source: str, check: Any, attrs: dict[str, Any]) -> _Decl:
    undecided: tuple[str, str] | None = None
    for attr in check.attributes:
        if attr not in attrs:
            return _Decl(source, check.kind, attr, "FAIL", None, f"{attr} is missing in {source} (defaults to false)")
        value = attrs[attr]
        if value is False:
            return _Decl(source, check.kind, attr, "FAIL", False, f"{attr} is false in {source}")
        if value is not True and undecided is None:
            what = f"unresolved ({value.reason})" if isinstance(value, Unresolved) else "not a boolean literal"
            undecided = (attr, what)
    if undecided:
        attr, what = undecided
        return _Decl(source, check.kind, attr, "INCONCLUSIVE", None, f"{attr} in {source} is {what}")
    return _Decl(source, check.kind, None, "PASS", True, f"every required flag is true in {source}")


def _check(source: str, check: Any, attrs: dict[str, Any]) -> _Decl:
    if check.kind == "value_in_fails":
        return _value_in_fails(source, check, attrs)
    if check.kind == "all_true":
        return _all_true(source, check, attrs)
    return _Decl(source, "present", getattr(check, "block", None), "PASS", None, f"declared by {source}")


def _inline(params: RelatedResourceParams, anchor: Resource) -> _Decl | None:
    """The inline declaration, or None when not declared inline (contributes nothing)."""
    check = params.inline
    if check is None:
        return None
    attrs = anchor.attributes
    if check.kind == "value_in_fails":
        return _check("inline", check, attrs) if check.attribute in attrs else None
    if check.kind == "all_true":
        return _check("inline", check, attrs) if any(a in attrs for a in check.attributes) else None
    # present
    name = check.block
    dynamic = any(isinstance(d, DynamicBlock) and d.name == name for d in attrs.get("__dynamic__", []))
    if name in attrs:
        value = attrs[name]
        if isinstance(value, list) and value and all(isinstance(b, Block) for b in value):
            return _Decl("inline", "present", name, "PASS", None, f"{name} is declared inline")
        if isinstance(value, list) and not value and not dynamic:
            return None  # explicit empty list declares no block (D83)
        return _Decl("inline", "present", name, "INCONCLUSIVE", None, f"{name} has an unsupported inline form")
    if dynamic:
        return _Decl("inline", "present", name, "INCONCLUSIVE", None, f"dynamic {name} block is not expanded")
    return None


# ----------------------------------------------------------------------------- evaluation

def evaluate(params: RelatedResourceParams, resources: list[Resource], ctx: ScanContext) -> list[Evaluation]:
    anchors = [r for r in resources if r.type == params.anchor_type]
    if not anchors:
        return []  # B14: companions alone never produce results
    by_name = {a.name: a for a in anchors}
    by_literal: dict[str, list[Resource]] = defaultdict(list)
    for a in anchors:
        if (name := _literal_name(a)) is not None:
            by_literal[name].append(a)

    state = {a.address: _AnchorState() for a in anchors}
    unresolved_types: list[str] = []
    orphan_literal = False
    companion_types = [c.type for c in params.companions]

    for ctype in dict.fromkeys(companion_types):
        for c in (r for r in resources if r.type == ctype):
            target = c.attributes.get(NAME_ATTRIBUTE)
            known = c.existence == "yes"
            matched: list[Resource] = []
            if isinstance(target, Unresolved) and target.ref and target.ref[0] == params.anchor_type:
                _, name, attr = target.ref
                if name not in by_name:
                    continue  # B12: targets a bucket outside the file
                if attr in REF_ATTRIBUTES:
                    matched = [by_name[name]]
            elif isinstance(target, str):
                matched = by_literal.get(target, [])
                if not matched:
                    if known:
                        orphan_literal = True
                        continue
                elif len(matched) > 1:  # D81
                    for a in matched:
                        state[a.address].flags.append("companion literal name matches more than one bucket")
                    continue
            if not matched:
                unresolved_types.append(ctype)
                continue
            anchor_state = state[matched[0].address]
            anchor_state.matched[ctype].append(c)
            if not known:
                anchor_state.flags.append(f"companion {c.address} has unknown existence (count/for_each)")

    results: list[Evaluation] = []
    for a in anchors:
        st = state[a.address]
        decls: list[_Decl] = []
        if (inline := _inline(params, a)) is not None:
            decls.append(inline)
        for check in params.companions:
            matched = st.matched.get(check.type, [])
            if len(matched) > 1:
                decls.append(_Decl(check.type, check.kind, None, "INCONCLUSIVE", None,
                                   f"{CONFLICT}: {len(matched)} {check.type} resources match this bucket"))
            elif matched:
                c = matched[0]
                if c.existence == "yes":
                    decls.append(_check(c.address, check, c.attributes))

        if not decls and not st.flags:
            outcome, why, from_missing = params.on_missing, (
                f"no inline declaration and no matched companion; on_missing = {params.on_missing} applied"), True
        else:
            parts = [d.outcome for d in decls] + ["INCONCLUSIVE"] * len(st.flags)
            outcome, from_missing = precedence(parts), False
            deciding = next((d for d in decls if d.outcome == outcome), None)
            if outcome == "PASS":
                why = "every declaration passes"
            elif deciding is not None:
                why = deciding.reason
            else:
                why = st.flags[0]

        if outcome == "PASS" or from_missing:  # §8.5: a declared FAIL keeps FAIL precedence
            if unresolved_types:
                outcome, why = "INCONCLUSIVE", f"unresolved companion of type {unresolved_types[0]} may apply"
            elif orphan_literal and _literal_name(a) is None:
                outcome, why = "INCONCLUSIVE", ORPHAN_MESSAGE

        evidence = {"anchor": a.address, "declarations": [d.evidence() for d in decls]}
        results.append(Evaluation(a.address, outcome, evidence, why, a.line))
    return results
