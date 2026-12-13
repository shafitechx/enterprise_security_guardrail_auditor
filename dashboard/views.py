"""Pure presentation helpers for the dashboard: no Streamlit, no backend imports, so they are unit-testable.

Everything shown comes from API responses. Evidence is re-filtered here against an explicit allow-list (defence
in depth on top of the backend's redaction, REQUIREMENTS §7.2/§15): unknown keys are dropped, never displayed.
"""
from __future__ import annotations

import json
from typing import Any

import plotly.graph_objects as go

OUTCOME_ORDER = ("FAIL", "INCONCLUSIVE", "PASS", "NOT_APPLICABLE")

# Status palette (dataviz reference: critical / warning / good) plus a neutral gray for "not applicable".
# Colour never carries meaning alone: every mark also carries its outcome label and count.
OUTCOME_COLORS = {"FAIL": "#dc3c3d", "INCONCLUSIVE": "#fbb315", "PASS": "#0aac23", "NOT_APPLICABLE": "#8a8a8a"}
OUTCOME_LABELS = {
    "FAIL": "FAIL",
    "INCONCLUSIVE": "INCONCLUSIVE: could not be decided statically",
    "PASS": "PASS",
    "NOT_APPLICABLE": "NOT APPLICABLE: no in-scope resources",
}
OUTCOME_ICONS = {"FAIL": "✖", "INCONCLUSIVE": "?", "PASS": "✔", "NOT_APPLICABLE": "–"}
SEVERITY_COLORS = {"CRITICAL": "#dc3c3d", "HIGH": "#f18a59", "MEDIUM": "#fbb315", "LOW": "#8a8a8a", "None": "#0aac23"}
TRACK_COLOR = "#e7e7e7"
TEXT_COLOR = "#0b0b0b"

# Every evidence key any evaluator emits (app/engine/evaluators/*). Anything else is dropped.
EVIDENCE_KEYS = frozenset({
    "ingress_index", "from_port", "to_port", "protocol", "cidr",                    # network_exposure
    "statement_index", "effect", "action", "resource",                               # iam_wildcard
    "attribute", "observed_value",                                                   # attribute_match
    "pattern_set", "line", "masked_value",                                           # secret_pattern
    "anchor", "declarations",                                                        # related_resource
})
DECLARATION_KEYS = frozenset({"source", "kind", "attribute", "outcome", "observed_value"})
_SCALAR = (str, int, float, bool, type(None))
MAX_VALUE_CHARS = 128


def _scalar(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
        return value[:MAX_VALUE_CHARS] + "…"
    return value if isinstance(value, _SCALAR) else None


def safe_evidence(evidence: Any) -> dict[str, Any]:
    """Allow-listed, scalar-only view of a result's evidence. Non-dict input → {}."""
    if not isinstance(evidence, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in evidence.items():
        if key not in EVIDENCE_KEYS:
            continue
        if key == "declarations":
            if isinstance(value, list):
                out[key] = [{k: _scalar(v) for k, v in d.items() if k in DECLARATION_KEYS}
                            for d in value if isinstance(d, dict)]
            continue
        if isinstance(value, _SCALAR):
            out[key] = _scalar(value)
    return out


def evidence_text(evidence: Any) -> str:
    safe = safe_evidence(evidence)
    return json.dumps(safe, sort_keys=True) if safe else ""


def outcome_label(outcome: str) -> str:
    return f"{OUTCOME_ICONS.get(outcome, '')} {OUTCOME_LABELS.get(outcome, outcome)}".strip()


def score_text(summary: dict[str, Any]) -> str:
    display = summary.get("risk_score_display")
    return "N/A" if display is None else str(display)


def score_explanation(summary: dict[str, Any]) -> str:
    """§10: formula, numerator, denominator and exclusions, in words."""
    num, den = summary.get("numerator"), summary.get("denominator")
    excluded = summary.get("excluded_controls", 0)
    formula = "Risk score = 100 × Σ weight of FAIL controls ÷ Σ weight of PASS and FAIL controls."
    if not den:
        body = ("No control reached PASS or FAIL, so the denominator is 0 and the score is N/A "
                "(not 0: nothing was conclusively assessed).")
    else:
        body = (f"Numerator {_num(num)} ÷ denominator {_num(den)} × 100 = {summary.get('risk_score'):.2f}, "
                f"displayed as {score_text(summary)} (rounded half up).")
    excl = (f" {excluded} control(s) are excluded from the score because their outcome is INCONCLUSIVE or "
            f"NOT_APPLICABLE; each control counts once, whatever its number of resources.")
    return f"{formula} {body}{excl}"


def _num(value: Any) -> str:
    return f"{value:g}" if isinstance(value, (int, float)) else "–"


def risk_gauge(summary: dict[str, Any]) -> go.Figure:
    """0–100 gauge. The bar takes the colour of the highest failed severity; the track is neutral (no rainbow
    bands). When the score is N/A the needle bar is empty and the centre reads "N/A"."""
    score = summary.get("risk_score")
    severity = str(summary.get("highest_failed_severity") or "None")
    na = score is None
    fig = go.Figure(go.Indicator(
        mode="gauge" if na else "gauge+number",
        value=0 if na else float(score),
        number={"valueformat": ".0f", "font": {"size": 48, "color": TEXT_COLOR}},
        title={"text": "Risk score", "font": {"size": 16, "color": TEXT_COLOR}},
        gauge={
            "shape": "angular",
            "axis": {"range": [0, 100], "tickvals": [0, 25, 50, 75, 100], "tickcolor": "#c2c2c2",
                     "tickfont": {"color": "#5e5e5e"}},
            "bar": {"color": TRACK_COLOR if na else SEVERITY_COLORS.get(severity, "#8a8a8a"), "thickness": 0.6},
            "bgcolor": TRACK_COLOR, "borderwidth": 0,
        },
    ))
    if na:
        fig.add_annotation(text="N/A", x=0.5, y=0.12, xref="paper", yref="paper", showarrow=False,
                           font={"size": 48, "color": TEXT_COLOR})
    fig.update_layout(height=260, margin={"t": 50, "b": 10, "l": 30, "r": 30},
                      paper_bgcolor="rgba(0,0,0,0)")
    return fig


def outcome_chart(outcome_counts: dict[str, int]) -> go.Figure:
    """Control-level outcome counts as a horizontal bar per outcome, labelled with its count (no legend needed:
    each bar is named on the axis)."""
    outcomes = list(OUTCOME_ORDER)
    counts = [int(outcome_counts.get(o, 0)) for o in outcomes]
    fig = go.Figure(go.Bar(
        x=counts, y=[outcome_label(o) for o in outcomes], orientation="h",
        marker={"color": [OUTCOME_COLORS[o] for o in outcomes], "line": {"width": 0}},
        text=counts, textposition="outside", textfont={"color": TEXT_COLOR}, cliponaxis=False,
        hovertemplate="%{y}: %{x} control(s)<extra></extra>",
    ))
    fig.update_layout(height=220, margin={"t": 10, "b": 30, "l": 10, "r": 40}, bargap=0.35,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", showlegend=False,
                      xaxis={"title": "controls", "gridcolor": TRACK_COLOR, "zerolinecolor": "#c2c2c2",
                             "rangemode": "tozero", "dtick": 1 if max(counts, default=0) <= 10 else None},
                      yaxis={"autorange": "reversed"})
    return fig


def severity_badge_html(severity: str | None) -> str:
    sev = str(severity or "None")
    label = "No failed controls" if sev == "None" else f"Highest failed severity: {sev}"
    color = SEVERITY_COLORS.get(sev, "#8a8a8a")
    text = TEXT_COLOR if sev in {"MEDIUM"} else "#ffffff"
    return (f'<span style="display:inline-block;padding:4px 12px;border-radius:12px;background:{color};'
            f'color:{text};font-weight:600">{label}</span>')


def aggregate_rows(aggregates: list[dict[str, Any]], snapshot: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Control-level table (§9) with a reason for INCONCLUSIVE and NOT_APPLICABLE."""
    types = {c["control_key"]: c.get("resource_types", []) for c in (snapshot or {}).get("controls", [])}
    rows = []
    for a in aggregates:
        counts = a.get("result_counts", {})
        outcome = a["outcome"]
        if outcome == "NOT_APPLICABLE":
            scope = ", ".join(types.get(a["control_key"], [])) or "its resource types"
            reason = f"No in-scope resource ({scope}) in the file; excluded from the score."
        elif outcome == "INCONCLUSIVE":
            reason = (f"{counts.get('INCONCLUSIVE', 0)} resource(s) could not be decided statically and none "
                      f"failed; excluded from the score. See resource-level reasons below.")
        else:
            reason = ""
        rows.append({
            "Control": a["control_key"], "Name": a.get("name", ""), "Severity": a.get("severity"),
            "Weight": a.get("weight_used"), "Outcome": outcome_label(outcome),
            "PASS": counts.get("PASS", 0), "FAIL": counts.get("FAIL", 0),
            "INCONCLUSIVE": counts.get("INCONCLUSIVE", 0), "Reason": reason,
        })
    return rows


def result_rows(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Resource-level table. The explanation is the INCONCLUSIVE reason when the outcome is INCONCLUSIVE."""
    return [{
        "Control": r["control_key"], "Resource": r["resource_address"], "Outcome": outcome_label(r["outcome"]),
        "Line": r.get("source_location") or "", "Explanation / reason": r.get("explanation", ""),
        "Evidence (redacted)": evidence_text(r.get("evidence")),
    } for r in sorted(results, key=lambda r: (OUTCOME_ORDER.index(r["outcome"]) if r["outcome"] in OUTCOME_ORDER
                                              else 9, r["control_key"], r["resource_address"]))]


def finding_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{
        "Severity": f["severity"], "Control": f["control_key"], "Resource": f["resource_address"],
        "Title": f["title"], "Remediation": f["remediation"], "Evidence (redacted)": evidence_text(f.get("evidence")),
    } for f in findings]


def error_text(code: str, message: str) -> str:
    return f"**{code}**: {message}"


def parse_parameters(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse the parameters textarea. Returns (value, None) or (None, local error message)."""
    try:
        value = json.loads(text)
    except ValueError as exc:
        return None, f"Parameters are not valid JSON (line {exc.lineno}, column {exc.colno})."  # type: ignore[attr-defined]
    if not isinstance(value, dict):
        return None, "Parameters must be a JSON object."
    return value, None
