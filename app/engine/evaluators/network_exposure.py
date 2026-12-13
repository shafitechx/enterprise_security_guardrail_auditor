"""network_exposure (REQUIREMENTS §8.2).

Scope: inline ``ingress`` blocks on ``aws_security_group``. Egress is ignored. Any other resource type in the
control's ``resource_types`` (``aws_security_group_rule``, ``aws_vpc_security_group_ingress_rule``) is
observed-but-unsupported: never analysed, one INCONCLUSIVE per rule resource at its own address.

An ingress entry exposes ``port`` when ALL hold:
  1. protocol ∈ protocols (case-insensitive string compare; numeric 6 ≡ "6");
  2. for protocols other than "-1": from_port ≤ port ≤ to_port ("-1" = all protocols and all ports);
  3. at least one entry of cidr_blocks / ipv6_cidr_blocks is unrestricted: ``ipaddress.ip_network(c,
     strict=False).prefixlen == 0`` (no string comparison).

Each condition is three-valued (True / False / unknown). Entry outcome (D57): all True → FAIL; any False →
PASS; otherwise INCONCLUSIVE. A literal that is not a valid CIDR makes the entry INCONCLUSIVE unless the entry
FAILs through another CIDR (D58). Resource outcome = §7.5 precedence over its entries and any
``dynamic "ingress"`` block (INCONCLUSIVE partial). No ingress → PASS.

Evidence (allow-listed): ``{ingress_index, from_port, to_port, protocol, cidr}`` for the deciding entry.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from app.engine.normalizer import Block, DynamicBlock, Resource, Unresolved
from app.engine.results import Evaluation, ScanContext, precedence
from app.schemas.evaluator_params import NetworkExposureParams

ANALYSED_TYPE = "aws_security_group"
UNSUPPORTED_MESSAGE = "unsupported rule resource; not analysed"
ALL = "-1"
UNKNOWN = None  # third truth value


@dataclass(frozen=True)
class _Entry:
    outcome: str
    evidence: dict[str, Any]
    reason: str


def _int_literal(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _protocol(value: Any) -> str | None:
    """Literal protocol as a lower-case string, or None if undecidable (missing, unresolved, bool, float)."""
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _cidr_condition(entry: Block) -> tuple[bool | None, str | None, bool]:
    """(condition 3, offending unrestricted CIDR, saw an invalid literal)."""
    unknown = False
    invalid = False
    for attr in ("cidr_blocks", "ipv6_cidr_blocks"):
        if attr not in entry:
            continue
        values = entry[attr]
        if not isinstance(values, list):  # unresolved list (var.x) or unsupported shape
            unknown = True
            continue
        for v in values:
            if not isinstance(v, str):  # Unresolved element or non-string literal
                unknown = True
                continue
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                invalid = True
                continue
            if net.prefixlen == 0:
                return True, v, invalid
    if unknown or invalid:
        return UNKNOWN, None, invalid
    return False, None, invalid


def _evaluate_entry(index: int, entry: Block, params: NetworkExposureParams) -> _Entry:
    protocols = {p.lower() for p in params.protocols}
    raw_from, raw_to = entry.get("from_port"), entry.get("to_port")
    from_port, to_port = _int_literal(raw_from), _int_literal(raw_to)
    proto = _protocol(entry.get("protocol"))

    # condition 1 — protocol
    c1 = UNKNOWN if proto is None else (proto in protocols)
    # condition 2 — ports (skipped for "-1")
    if proto == ALL:
        c2: bool | None = True
    elif from_port is None or to_port is None or from_port > to_port:  # missing/unresolved/str/float/reversed
        c2 = UNKNOWN
    else:
        c2 = from_port <= params.port <= to_port
    # condition 3 — unrestricted CIDR
    c3, cidr, invalid = _cidr_condition(entry)

    evidence = {"ingress_index": index, "from_port": from_port, "to_port": to_port,
                "protocol": proto if c1 else None, "cidr": cidr}
    if c1 is True and c2 is True and c3 is True:
        port_text = "all ports" if proto == ALL else f"port {params.port}"
        return _Entry("FAIL", evidence,
                      f"ingress[{index}] allows protocol {proto} on {port_text} from unrestricted CIDR {cidr}")
    if invalid:
        return _Entry("INCONCLUSIVE", evidence, f"ingress[{index}] contains an invalid CIDR literal")
    if False in (c1, c2, c3):
        return _Entry("PASS", {}, f"ingress[{index}] does not expose port {params.port} to an unrestricted CIDR")
    unknown = [name for name, c in (("protocol", c1), ("ports", c2), ("CIDRs", c3)) if c is UNKNOWN]
    return _Entry("INCONCLUSIVE", evidence,
                  f"ingress[{index}] cannot be decided: {', '.join(unknown)} unresolved, missing or not a "
                  "supported literal")


def _evaluate_group(r: Resource, params: NetworkExposureParams) -> Evaluation:
    parts: list[_Entry] = []
    ingress = r.attributes.get("ingress")
    if ingress is not None:
        if isinstance(ingress, list) and all(isinstance(e, Block) for e in ingress):
            parts.extend(_evaluate_entry(i, e, params) for i, e in enumerate(ingress))
        elif isinstance(ingress, list) and not ingress:
            pass  # explicit `ingress = []` declares no ingress (D16)
        else:
            what = "unresolved" if isinstance(ingress, Unresolved) else "attribute-form"
            parts.append(_Entry("INCONCLUSIVE", {}, f"{what} ingress is not analysed in P0"))
    if any(isinstance(d, DynamicBlock) and d.name == "ingress" for d in r.attributes.get("__dynamic__", [])):
        parts.append(_Entry("INCONCLUSIVE", {}, 'dynamic "ingress" block is not expanded; not analysed'))

    if not parts:
        return Evaluation(r.address, "PASS", {}, "no inline ingress rules", r.line)
    outcome = precedence(p.outcome for p in parts)
    decisive = next(p for p in parts if p.outcome == outcome)
    if outcome == "PASS":
        return Evaluation(r.address, "PASS", {},
                          f"no ingress rule exposes port {params.port} to an unrestricted CIDR", r.line)
    return Evaluation(r.address, outcome, decisive.evidence, decisive.reason, r.line)


def evaluate(params: NetworkExposureParams, resources: list[Resource], ctx: ScanContext) -> list[Evaluation]:
    results: list[Evaluation] = []
    for r in resources:
        if r.type == ANALYSED_TYPE:
            results.append(_evaluate_group(r, params))
        else:
            results.append(Evaluation(r.address, "INCONCLUSIVE", {}, UNSUPPORTED_MESSAGE, r.line))
    return results
