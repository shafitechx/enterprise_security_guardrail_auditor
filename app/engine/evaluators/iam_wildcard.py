"""iam_wildcard (REQUIREMENTS §8.3).

Analysed: the policy attribute named in ``policy_attributes`` for each configured policy resource type.
Supported document forms:
  * a literal JSON string (quoted string or heredoc without interpolation) → ``json.loads``;
  * a ``jsonencode({...})`` object literal (the forms proven in Phase 0; normalised to ``JsonEncoded``).
Everything else (``data.aws_iam_policy_document.*``, ``file()``, ``templatefile()``, ``jsonencode(var.x)``,
interpolated heredocs, variables, missing attribute, invalid JSON) → INCONCLUSIVE.

Statement outcome:
  * missing ``Effect``, ``Action``/``NotAction`` or ``Resource``/``NotResource`` → INCONCLUSIVE (also for Deny, D65);
  * ``Effect`` must be exactly "Allow" or "Deny" (case-sensitive, D66); unresolved → unknown;
  * "Deny" → PASS (never fails);
  * Allow with ``NotAction`` / ``NotResource`` → INCONCLUSIVE;
  * Allow: "Action contains *" and "Resource contains *" are three-valued (exact "*" string or list element);
    both true → FAIL; either definitely false → PASS (D68); otherwise INCONCLUSIVE.
Resource outcome = §7.5 precedence over its statements. An empty statement list → INCONCLUSIVE (D67).

``aws_iam_role`` (observed-but-unsupported): an ``inline_policy`` block (static or dynamic) → INCONCLUSIVE
"inline role policy not analysed"; otherwise no result (trust policies are out of scope).

Evidence (allow-listed): ``{statement_index, effect, action, resource}``; ``effect`` only as "Allow"/"Deny",
``action``/``resource`` only as the literal "*". The policy document is never returned or echoed.
"""
from __future__ import annotations

import json
from typing import Any

from app.engine.normalizer import DynamicBlock, JsonEncoded, Resource, Unresolved
from app.engine.results import Evaluation, ScanContext, precedence
from app.schemas.evaluator_params import IamWildcardParams

ROLE_TYPE = "aws_iam_role"
ROLE_MESSAGE = "inline role policy not analysed"
WILDCARD = "*"
UNKNOWN = None


def result_types(params: IamWildcardParams, resource_types: tuple[str, ...]) -> set[str]:
    """Existence guard applies to everything except aws_iam_role, which yields a result only with inline_policy."""
    return {t for t in resource_types if t != ROLE_TYPE}


def _contains_wildcard(value: Any) -> bool | None:
    """Three-valued: True if value is "*" or a list containing "*"; False if a fully literal string/list without
    it; UNKNOWN for unresolved or non-string literals."""
    if isinstance(value, str):
        return value == WILDCARD
    if isinstance(value, list):
        if any(v == WILDCARD for v in value if isinstance(v, str)):
            return True
        return False if all(isinstance(v, str) for v in value) else UNKNOWN
    return UNKNOWN


def _statement(index: int, s: Any) -> tuple[str, dict[str, Any], str]:
    where = f"statement {index}"
    if not isinstance(s, dict):
        return "INCONCLUSIVE", {"statement_index": index}, f"{where} is not an object literal; not analysed"
    missing = [name for name, keys in (("Effect", ("Effect",)), ("Action/NotAction", ("Action", "NotAction")),
                                       ("Resource/NotResource", ("Resource", "NotResource")))
               if not any(k in s for k in keys)]
    if missing:
        return "INCONCLUSIVE", {"statement_index": index}, f"{where} is missing {', '.join(missing)}"

    effect = s["Effect"]
    if isinstance(effect, Unresolved):
        effect_known: str | None = None
    elif effect in ("Allow", "Deny"):
        effect_known = effect
    else:
        return "INCONCLUSIVE", {"statement_index": index}, f"{where} has an Effect other than Allow or Deny"
    evidence: dict[str, Any] = {"statement_index": index, "effect": effect_known}

    if effect_known == "Deny":
        return "PASS", {}, f"{where} is a Deny statement"
    if "NotAction" in s or "NotResource" in s:
        which = " and ".join(k for k in ("NotAction", "NotResource") if k in s)
        return "INCONCLUSIVE", evidence, f"{where} is an Allow statement using {which}; not analysed"

    action = _contains_wildcard(s.get("Action"))
    resource = _contains_wildcard(s.get("Resource"))
    if effect_known == "Allow" and action is True and resource is True:
        return "FAIL", {**evidence, "action": WILDCARD, "resource": WILDCARD}, \
            f'{where} allows Action "*" on Resource "*"'
    if action is False or resource is False:
        return "PASS", {}, f'{where} does not combine Action "*" with Resource "*"'
    unknown = [n for n, c in (("Effect", effect_known is None), ("Action", action is UNKNOWN),
                              ("Resource", resource is UNKNOWN)) if c]
    return "INCONCLUSIVE", evidence, f"{where} cannot be decided: {', '.join(unknown)} unresolved or not a string"


def _document(value: Any) -> tuple[Any, str | None]:
    """(document, None) or (None, reason) when no supported document is available."""
    if isinstance(value, Unresolved):
        return None, f"policy is unresolved ({value.reason}); not a supported literal form"
    if isinstance(value, JsonEncoded):
        return value.document, None
    if isinstance(value, str):
        try:
            return json.loads(value), None
        except ValueError:
            return None, "policy literal is not valid JSON"
    return None, "policy value is not a supported literal form"


def _evaluate_policy(r: Resource, attr: str) -> Evaluation:
    def result(outcome: str, evidence: dict[str, Any], why: str) -> Evaluation:
        return Evaluation(r.address, outcome, evidence, why, r.line)

    if attr not in r.attributes:
        return result("INCONCLUSIVE", {}, f"policy attribute {attr} is missing")
    doc, problem = _document(r.attributes[attr])
    if problem:
        return result("INCONCLUSIVE", {}, problem)
    if not isinstance(doc, dict):
        return result("INCONCLUSIVE", {}, "policy document is not an object")
    if "Statement" not in doc:
        return result("INCONCLUSIVE", {}, "policy document has no statement element")
    statements = doc["Statement"]
    if isinstance(statements, dict):
        statements = [statements]
    if isinstance(statements, Unresolved):
        return result("INCONCLUSIVE", {}, f"policy statements are unresolved ({statements.reason})")
    if not isinstance(statements, list):
        return result("INCONCLUSIVE", {}, "policy statements are neither an object nor a list")
    if not statements:
        return result("INCONCLUSIVE", {}, "policy has an empty statement list; nothing to decide")

    parts = [_statement(i, s) for i, s in enumerate(statements)]
    outcome = precedence(p[0] for p in parts)
    if outcome == "PASS":
        return result("PASS", {}, 'no Allow statement combines Action "*" with Resource "*"')
    _, evidence, why = next(p for p in parts if p[0] == outcome)
    return result(outcome, evidence, why)


def _evaluate_role(r: Resource) -> Evaluation | None:
    dynamic = any(isinstance(d, DynamicBlock) and d.name == "inline_policy"
                  for d in r.attributes.get("__dynamic__", []))
    if "inline_policy" in r.attributes or dynamic:
        return Evaluation(r.address, "INCONCLUSIVE", {}, ROLE_MESSAGE, r.line)
    return None


def evaluate(params: IamWildcardParams, resources: list[Resource], ctx: ScanContext) -> list[Evaluation]:
    results: list[Evaluation] = []
    for r in resources:
        if r.type == ROLE_TYPE:
            role = _evaluate_role(r)
            if role is not None:
                results.append(role)
        elif r.type in params.policy_attributes:
            results.append(_evaluate_policy(r, params.policy_attributes[r.type]))
        else:  # in the control's resource_types but no policy attribute configured (D69)
            results.append(Evaluation(r.address, "INCONCLUSIVE", {},
                                      "no policy attribute configured for this resource type; not analysed", r.line))
    return results
