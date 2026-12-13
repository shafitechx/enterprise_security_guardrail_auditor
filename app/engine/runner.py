"""Engine entry point for one control: registry → existence guard (§7.3) → evaluator → global redaction.

Evaluators receive only normalised resources. Resources whose existence is unknown (non-literal count,
for_each, duplicate address) are not passed to the evaluator for result-bearing types; each produces
INCONCLUSIVE instead.
"""
from __future__ import annotations

from app.engine.normalizer import NormalizedDocument, Resource
from app.engine.redaction import scrub_evidence, scrub_text
from app.engine.registry import get_spec, validate_parameters
from app.engine.results import ControlSpec, Evaluation, ResultRecord, ScanContext

FILE_SCOPE = "*"
MAX_EXPLANATION = 600

_EXISTENCE_MESSAGES = {
    "count_non_literal": "resource existence unknown: non-literal count; not evaluated",
    "for_each": "resource existence unknown: for_each is not expanded in P0; not evaluated",
    "duplicate_address": "resource existence unknown: duplicate resource address; not evaluated",
    "unsupported_shape": "resource block has an unsupported shape; not evaluated",
}


def _existence_unknown(resource: Resource) -> Evaluation:
    message = _EXISTENCE_MESSAGES.get(resource.existence_reason or "", "resource existence unknown; not evaluated")
    return Evaluation(resource.address, "INCONCLUSIVE", {}, message, resource.line)


def run_control(spec: ControlSpec, doc: NormalizedDocument, ctx: ScanContext) -> list[ResultRecord]:
    evaluator = get_spec(spec.evaluator_type)
    if evaluator.evaluate is None:
        raise NotImplementedError(f"evaluator not implemented: {spec.evaluator_type}")
    params = validate_parameters(spec.evaluator_type, spec.parameters)

    if FILE_SCOPE in spec.resource_types:
        in_scope = list(doc.resources)
        guarded: set[str] = set()
    else:
        in_scope = [r for r in doc.resources if r.type in spec.resource_types]
        guarded = evaluator.result_types(params, spec.resource_types) if evaluator.result_types else set(spec.resource_types)

    evaluations: list[Evaluation] = []
    passed_on: list[Resource] = []
    for r in in_scope:
        if r.existence != "yes" and r.type in guarded:
            evaluations.append(_existence_unknown(r))
        else:
            passed_on.append(r)
    evaluations.extend(evaluator.evaluate(params, passed_on, ctx))

    order = {r.address: i for i, r in enumerate(in_scope)}
    evaluations.sort(key=lambda e: order.get(e.resource_address, len(order)))
    return [
        ResultRecord(
            control_key=spec.control_key,
            resource_address=e.resource_address,
            outcome=e.outcome,
            evidence=scrub_evidence(e.evidence),
            explanation=scrub_text(e.explanation, limit=MAX_EXPLANATION),
            source_location=str(e.line) if isinstance(e.line, int) else None,
        )
        for e in evaluations
    ]
