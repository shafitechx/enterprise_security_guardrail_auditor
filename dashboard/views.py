"""Pure presentation helpers for the dashboard: no Streamlit, no backend imports, so they are unit-testable.

Everything shown comes from API responses. Evidence is re-filtered here against an explicit allow-list (defence
in depth on top of the backend's redaction, REQUIREMENTS §7.2/§15): unknown keys are dropped, never displayed.
"""
from __future__ import annotations

import json
from typing import Any

import plotly.graph_objects as go

from dashboard import theme, ui

OUTCOME_ORDER = ("FAIL", "INCONCLUSIVE", "PASS", "NOT_APPLICABLE")

# Status palette from dashboard/theme.py (D114): accessible fills, checked by tests. Colour never carries meaning
# alone: every mark also carries its outcome label and count.
OUTCOME_COLORS = dict(theme.OUTCOME_FILL)
OUTCOME_LABELS = {
    "FAIL": "FAIL",
    "INCONCLUSIVE": "INCONCLUSIVE: could not be decided statically",
    "PASS": "PASS",
    "NOT_APPLICABLE": "NOT APPLICABLE: no in-scope resources",
}
OUTCOME_ICONS = {"FAIL": "✖", "INCONCLUSIVE": "?", "PASS": "✔", "NOT_APPLICABLE": "–"}
SEVERITY_COLORS = dict(theme.SEVERITY_FILL)
TRACK_COLOR = theme.TRACK
INCOMPLETE_COLOR = theme.INCOMPLETE_FILL
TEXT_COLOR = theme.TEXT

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
    counts = _counts(summary)
    title = "Risk score"
    if counts["INCONCLUSIVE"]:  # §9: a partial assessment is labelled as such on the gauge itself (D113)
        coverage = summary.get("coverage") or {}
        title = (f"Risk score (partial: {coverage.get('conclusive', 0)} of {coverage.get('applicable', 0)} "
                 f"controls conclusive)")
    bar_color = TRACK_COLOR if na else SEVERITY_COLORS.get(severity, theme.OUTCOME_FILL["NOT_APPLICABLE"])
    if not na and severity == "None" and counts["INCONCLUSIVE"]:
        bar_color = INCOMPLETE_COLOR  # never the "good" green when the assessment is incomplete
    fig = go.Figure(go.Indicator(
        mode="gauge" if na else "gauge+number",
        value=0 if na else float(score),
        number={"valueformat": ".0f", "font": {"size": 48, "color": TEXT_COLOR}},
        title={"text": title, "font": {"size": 16, "color": TEXT_COLOR}},
        gauge={
            "shape": "angular",
            "axis": {"range": [0, 100], "tickvals": [0, 25, 50, 75, 100], "tickcolor": theme.BORDER,
                     "tickfont": {"color": theme.TEXT_MUTED}},
            "bar": {"color": bar_color, "thickness": 0.6},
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
                      xaxis={"title": "controls", "gridcolor": TRACK_COLOR, "zerolinecolor": theme.BORDER,
                             "rangemode": "tozero", "dtick": 1 if max(counts, default=0) <= 10 else None},
                      yaxis={"autorange": "reversed"})
    return fig


def severity_badge_html(severity: str | None, inconclusive: int = 0) -> str:
    """Highest-failed-severity badge. With nothing failed but INCONCLUSIVE controls present it is amber and says
    the assessment is incomplete: it is never the green "clean" badge (REQUIREMENTS §9, D113). Rendered by the shared
    pill component with accessible colours (D114)."""
    return ui.severity_pill(severity, inconclusive)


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


def _counts(summary: dict[str, Any]) -> dict[str, int]:
    raw = summary.get("outcome_counts") or {}
    return {o: int(raw.get(o, 0) or 0) for o in OUTCOME_ORDER}


def assessment_banner(summary: dict[str, Any]) -> tuple[str, str]:
    """Plain-language verdict for a COMPLETED scan: (level, markdown). ``level`` is the Streamlit alert kind
    (error, warning, success, info). REQUIREMENTS §9: a scan with any INCONCLUSIVE control is never presented as
    fully clean, so "success" is returned only when nothing failed and nothing is INCONCLUSIVE (D113)."""
    c = _counts(summary)
    fail, inc, ok, na = c["FAIL"], c["INCONCLUSIVE"], c["PASS"], c["NOT_APPLICABLE"]
    applicable = fail + inc + ok
    if fail:
        text = (f"**{fail} control(s) failed.** Each failing resource has a finding with its remediation.")
        if inc:
            text += (f" {inc} more control(s) could not be decided statically (INCONCLUSIVE), so the assessment is "
                     f"also incomplete.")
        return "error", text
    if inc:
        return "warning", (f"**Incomplete assessment: this is not a clean result.** No control failed, but {inc} of "
                           f"{applicable} applicable control(s) could not be decided statically (INCONCLUSIVE). "
                           f"Review their reasons before treating this file as compliant.")
    if ok:
        text = f"**All {ok} applicable control(s) passed.**"
        if na:
            text += f" {na} control(s) had no in-scope resource in this file (NOT APPLICABLE)."
        return "success", text + " This describes the declared intent in this one file, not deployed cloud state."
    return "info", ("**Nothing was assessed.** No control in this policy applies to the resources in this file, so "
                    "the risk score is N/A.")


def assessment_label(summary: dict[str, Any], status: str | None = None) -> str:
    """Short verdict for tables (History). Same rules as ``assessment_banner``."""
    if (status or summary.get("status")) == "FAILED":
        return "Scan failed"
    c = _counts(summary)
    if c["FAIL"]:
        return f"Findings ({c['FAIL']} failed" + (f", {c['INCONCLUSIVE']} inconclusive)" if c["INCONCLUSIVE"] else ")")
    if c["INCONCLUSIVE"]:
        return f"Incomplete ({c['INCONCLUSIVE']} inconclusive)"
    if c["PASS"]:
        return "Clean (all applicable passed)"
    return "Nothing assessed"


def no_findings_message(summary: dict[str, Any]) -> tuple[str, str]:
    """Message for an empty findings list: (level, text). Not "success" when anything is INCONCLUSIVE (§9)."""
    inc = _counts(summary)["INCONCLUSIVE"]
    if inc:
        return "warning", (f"No findings, because no control failed. {inc} control(s) are INCONCLUSIVE, so this is "
                           f"not a clean result.")
    return "success", "No findings: no control failed."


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


# ----------------------------------------------------------------------------- PI-3: New Scan and Results (D115)

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# Human labels for every allow-listed evidence key (same set as EVIDENCE_KEYS; a test keeps them in step).
EVIDENCE_LABELS = {
    "ingress_index": "Ingress block", "from_port": "From port", "to_port": "To port", "protocol": "Protocol",
    "cidr": "Source CIDR", "statement_index": "Policy statement", "effect": "Effect", "action": "Action",
    "resource": "Resource", "attribute": "Attribute", "observed_value": "Observed value",
    "pattern_set": "Secret pattern", "line": "Line", "masked_value": "Masked value", "anchor": "Bucket (anchor)",
    "declarations": "Declarations",
}
_MD_SPECIAL = "\\`*_{}[]<>()#+-.!|~"


def md_escape(text: Any) -> str:
    """Escape Markdown control characters in user-defined text (names, descriptions) before st.markdown."""
    return "".join(f"\\{ch}" if ch in _MD_SPECIAL else ch for ch in str(text).replace("\n", " "))


def _code(value: Any) -> str:
    """A scalar as a Markdown code span: literal, never interpreted (backticks and newlines neutralised)."""
    text = "null" if value is None else json.dumps(value) if isinstance(value, bool) else str(value)
    return "`" + text.replace("`", "'").replace("\n", " ") + "`"


def evidence_markdown(evidence: Any) -> str:
    """Allow-listed, redacted evidence as a readable Markdown list (labels + literal code spans). '' if none."""
    safe = safe_evidence(evidence)
    lines = []
    for key in EVIDENCE_LABELS:
        if key not in safe:
            continue
        if key == "declarations":
            for i, decl in enumerate(safe[key], start=1):
                parts = ", ".join(f"{k} {_code(decl[k])}" for k in sorted(decl))
                lines.append(f"- **Declaration {i}**: {parts}")
        else:
            lines.append(f"- **{EVIDENCE_LABELS[key]}**: {_code(safe[key])}")
    return "\n".join(lines)


def format_timestamp(value: Any) -> str:
    """'2026-12-13T22:24:07.431726' (naive UTC from the API) → '2026-12-13 22:24 UTC'. Unparseable → as is."""
    if not value:
        return "–"
    from datetime import datetime, timezone
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.strftime("%Y-%m-%d %H:%M UTC")


def format_bytes(size: Any) -> str:
    if not isinstance(size, int) or size < 0:
        return "–"
    for unit, factor in (("MiB", 1 << 20), ("KiB", 1 << 10)):
        if size >= factor:
            value = size / factor
            return f"{value:.0f} {unit}" if value == int(value) else f"{value:.1f} {unit}"
    return f"{size} bytes"


def upload_rules(settings: dict[str, Any] | None) -> str:
    limit = (settings or {}).get("effective_max_upload_bytes")
    size = f"up to {format_bytes(limit)}" if isinstance(limit, int) else "within the upload size limit"
    return (f"Exactly one `.tf` file · UTF-8 text · not empty · {size}. The file is analysed statically: it is never "
            f"executed, and its text is never stored.")


def policy_preview(policy: dict[str, Any], controls: list[dict[str, Any]]) -> dict[str, Any]:
    """What a scan with ``policy`` will evaluate: ACTIVE controls (with severity and weight) and skipped ones."""
    by_id = {c["id"]: c for c in controls}
    members = [by_id.get(ref["id"], ref) for ref in policy.get("controls", [])]
    active = [c for c in members if c.get("status") == "ACTIVE"]
    skipped = [c for c in members if c.get("status") != "ACTIVE"]
    return {
        "active": [{"Control": c["control_key"], "Severity": c.get("severity", ""), "Weight": c.get("risk_weight")}
                   for c in sorted(active, key=lambda c: (_sev_rank(c.get("severity")), c["control_key"]))],
        "skipped": [f"{c['control_key']} ({str(c.get('status', '')).lower()})" for c in skipped],
        "total_weight": sum(float(c.get("risk_weight") or 0) for c in active),
        "can_scan": bool(active),
    }


def _sev_rank(severity: Any) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def filter_results(results: list[dict[str, Any]], outcomes: Any = None, control: str | None = None,
                   query: str = "") -> list[dict[str, Any]]:
    """Resource-level results narrowed by outcome set, control key and a case-insensitive resource substring."""
    wanted = set(outcomes) if outcomes else set(OUTCOME_ORDER)
    q = (query or "").strip().lower()
    return [r for r in results if r["outcome"] in wanted and (not control or r["control_key"] == control)
            and (not q or q in str(r["resource_address"]).lower())]


def filter_findings(findings: list[dict[str, Any]], severities: Any = None,
                    control: str | None = None) -> list[dict[str, Any]]:
    """Findings narrowed by severity and control, most severe first, then control and resource."""
    wanted = set(severities) if severities else set(SEVERITY_ORDER)
    kept = [f for f in findings if f["severity"] in wanted and (not control or f["control_key"] == control)]
    return sorted(kept, key=lambda f: (_sev_rank(f["severity"]), f["control_key"], natural_key(f["resource_address"])))


def natural_key(text: Any) -> tuple:
    """Sort key that orders embedded numbers numerically: 'file.tf:4' before 'file.tf:37'."""
    import re
    return tuple(int(part) if part.isdigit() else part for part in re.split(r"(\d+)", str(text)))


SCORE_ROLE = {
    "FAIL": "Numerator and denominator",
    "PASS": "Denominator only",
    "INCONCLUSIVE": "Excluded: could not be decided",
    "NOT_APPLICABLE": "Excluded: nothing in scope",
}


def score_breakdown_rows(aggregates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per evaluated control showing how its snapshotted weight enters the §10 formula."""
    rows = [{"Control": a["control_key"], "Severity": a.get("severity"), "Outcome": a["outcome"].replace("_", " "),
             "Weight used": a.get("weight_used"), "Counts toward": SCORE_ROLE.get(a["outcome"], "Excluded")}
            for a in aggregates]
    order = {"FAIL": 0, "PASS": 1, "INCONCLUSIVE": 2, "NOT_APPLICABLE": 3}
    return sorted(rows, key=lambda r: (order.get(r["Outcome"].replace(" ", "_"), 9), r["Control"]))


def score_formula_markdown(summary: dict[str, Any]) -> str:
    num, den = summary.get("numerator"), summary.get("denominator")
    lines = ["**Risk score = 100 × (weight of FAIL controls) ÷ (weight of PASS and FAIL controls)**", ""]
    if not den:
        lines.append("- Denominator = **0**: no control was conclusively assessed, so the score is **N/A** (not 0).")
    else:
        lines += [f"- Numerator (weight of FAIL controls) = **{_num(num)}**",
                  f"- Denominator (weight of PASS and FAIL controls) = **{_num(den)}**",
                  f"- 100 × {_num(num)} ÷ {_num(den)} = **{summary.get('risk_score'):.2f}**, shown as "
                  f"**{score_text(summary)}** (rounded half up)"]
    lines.append("- Each control counts once, however many of its resources fail. INCONCLUSIVE and NOT APPLICABLE "
                 "controls are left out; skipped (inactive or archived) controls were not evaluated.")
    return "\n".join(lines)


# ----------------------------------------------------------------------------- PI-4: Controls and Policies (D116)

POLICY_KEY_PATTERN = r"^[A-Z0-9-]{3,64}$"
MAX_RISK_WEIGHT = 1000.0  # app/schemas/api.py PositiveWeight (le=1000)


def policy_key_problem(key: str) -> str | None:
    """Local check of a new policy key (same rule as the API's schema). None when valid."""
    import re
    if re.fullmatch(POLICY_KEY_PATTERN, key or ""):
        return None
    return "Policy key must be 3–64 characters using only capital letters A–Z, digits 0–9 and hyphens."


def control_status_options(status: str) -> tuple[str, ...]:
    """Statuses the edit form may offer. ARCHIVED is never offered (archive action only, terminal)."""
    return () if status == "ARCHIVED" else ("ACTIVE", "INACTIVE")


def policy_status_options(status: str) -> tuple[str, ...]:
    """Policies may be archived through PUT (REQUIREMENTS §5), so ARCHIVED is offered while not yet archived."""
    return () if status == "ARCHIVED" else ("ACTIVE", "INACTIVE", "ARCHIVED")


def control_label(control: dict[str, Any]) -> str:
    status = control.get("status", "")
    suffix = "" if status == "ACTIVE" else f" ({status})"
    return f"{control['control_key']} · {control.get('severity', '')}{suffix}"


def policy_control_options(controls: list[dict[str, Any]], policy: dict[str, Any] | None) -> dict[int, str]:
    """Selectable controls for a policy form: id → label. ARCHIVED controls are offered only when the policy
    already contains them (REQUIREMENTS §6: they cannot be newly added; an existing association may be kept)."""
    existing = set((policy or {}).get("control_ids", []))
    return {c["id"]: control_label(c) for c in controls if c.get("status") != "ARCHIVED" or c["id"] in existing}


def policy_rows(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for p in policies:
        refs = p.get("controls", [])
        active = sum(1 for c in refs if c.get("status") == "ACTIVE")
        rows.append({"ID": p["id"], "Key": p["policy_key"], "Name": p["name"], "Status": p["status"],
                     "Controls": len(refs), "ACTIVE controls": active,
                     "Ready to scan": "Yes" if p["status"] == "ACTIVE" and active else "No",
                     "Control keys": ", ".join(c["control_key"] for c in refs)})
    return rows


def policies_using(control_id: int, policies: list[dict[str, Any]]) -> list[str]:
    return [p["policy_key"] for p in policies if control_id in p.get("control_ids", [])]


# ----------------------------------------------------------------------------- PI-5: Dashboard and History (D117)

def latest_completed(scans: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Newest COMPLETED scan (the API lists newest first), or None."""
    return next((s for s in scans if s.get("status") == "COMPLETED"), None)


def findings_count(summary: dict[str, Any]) -> int:
    """Failing resources = findings (one per FAIL result), from the stored per-control affected counts."""
    return int(sum((summary.get("affected_resources_by_control") or {}).values()))


def dashboard_kpis(scans: list[dict[str, Any]], controls: list[dict[str, Any]],
                   policies: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """(label, value, hint) for the KPI row. Configuration figures are shown even before the first scan."""
    completed = sum(1 for s in scans if s.get("status") == "COMPLETED")
    failed = len(scans) - completed
    latest = latest_completed(scans)
    active_controls = sum(1 for c in controls if c.get("status") == "ACTIVE")
    ready = sum(1 for r in policy_rows(policies) if r["Ready to scan"] == "Yes")
    kpis = [("Scans run", str(len(scans)), f"{completed} completed · {failed} failed to parse")]
    if latest is not None:
        summary = latest.get("summary") or {}
        kpis.append(("Findings in latest scan", str(findings_count(summary)),
                     f"{(summary.get('outcome_counts') or {}).get('FAIL', 0)} failed control(s)"))
    kpis += [("ACTIVE controls", f"{active_controls} of {len(controls)}", "evaluated when their policy is used"),
             ("Policies ready to scan", f"{ready} of {len(policies)}", "ACTIVE with at least one ACTIVE control")]
    return kpis


def scan_rows(scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """History / recent-scans table: one row per scan with its verdict and formatted time."""
    return [{
        "Scan": s["scan_id"], "File": s["filename"], "Policy": (s.get("summary") or {}).get("policy_key"),
        "Status": s["status"], "Risk score": score_text(s.get("summary") or {}),
        "Assessment": assessment_label(s.get("summary") or {}, s["status"]),
        "Error": s.get("error_code") or "", "Created (UTC)": format_timestamp(s["created_at"]),
    } for s in scans]


def filter_scans(scans: list[dict[str, Any]], status: str | None = None, policy: str | None = None,
                 query: str = "") -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    return [s for s in scans if (not status or s.get("status") == status)
            and (not policy or (s.get("summary") or {}).get("policy_key") == policy)
            and (not q or q in str(s.get("filename", "")).lower())]


def snapshot_overview(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """The non-control parts of a scan snapshot as readable (Item, Value) rows. Never includes source text: the
    snapshot itself holds only metadata (REQUIREMENTS §13.1)."""
    snap = snapshot or {}
    scan, source, policy = snap.get("scan") or {}, snap.get("source") or {}, snap.get("policy") or {}
    settings, app = snap.get("settings") or {}, snap.get("app") or {}
    weights = settings.get("severity_weights") or {}
    rows = [
        ("Scan status", scan.get("status")), ("Error code", scan.get("error_code") or "none"),
        ("Started", format_timestamp(scan.get("created_at"))), ("Completed", format_timestamp(scan.get("completed_at"))),
        ("File", source.get("filename")), ("Size", format_bytes(source.get("byte_size"))),
        ("SHA-256", source.get("sha256")),
        ("Policy", f"{policy.get('policy_key')}: {policy.get('name')}"), ("Policy status at scan", policy.get("status")),
        ("Controls in policy", len(policy.get("control_keys") or [])),
        ("Skipped controls", ", ".join(f"{s['control_key']} ({s['reason']})" for s in snap.get("skipped") or [])
         or "none"),
        ("Default severity weights", ", ".join(f"{k} {_num(v)}" for k, v in weights.items()) or "–"),
        ("Upload limit", f"{format_bytes(settings.get('max_upload_bytes'))} (source: "
                         f"{settings.get('max_upload_bytes_source', '–')})"),
        ("GuardRail version", f"{app.get('version')} (commit {app.get('git_commit') or 'unknown'})"),
        ("python-hcl2", app.get("python_hcl2")),
        ("Schema versions", f"normaliser {app.get('normalizer_schema')}, evaluators {app.get('evaluator_schema')}"),
    ]
    return [{"Item": k, "Value": "" if v is None else str(v)} for k, v in rows]


def snapshot_control_rows(snapshot: dict[str, Any], current: list[dict[str, Any]] | None = None) -> list[dict]:
    """Controls as they were at scan time, next to their current weight and status, to show that past results are
    interpreted with the saved configuration (REQUIREMENTS §13.1, §20 demo step 8)."""
    now = {c["control_key"]: c for c in current or []}
    rows = []
    for c in (snapshot or {}).get("controls") or []:
        live = now.get(c["control_key"])
        changed = live is not None and (live.get("risk_weight") != c.get("risk_weight")
                                        or live.get("severity") != c.get("severity")
                                        or live.get("status") != c.get("status_at_scan"))
        rows.append({
            "Control": c["control_key"], "Severity at scan": c.get("severity"),
            "Weight used": "not evaluated" if c.get("weight_used") is None else _num(c.get("weight_used")),
            "Status at scan": c.get("status_at_scan"),
            "Weight now": "–" if live is None else _num(live.get("risk_weight")),
            "Status now": "–" if live is None else live.get("status"),
            "Changed since this scan": "Yes" if changed else "No",
        })
    return rows


# ----------------------------------------------------------------------------- PI-7: create a control (D119)

CONTROL_KEY_PATTERN = r"^[A-Z0-9-]{3,64}$"


def control_key_problem(key: str) -> str | None:
    import re
    if re.fullmatch(CONTROL_KEY_PATTERN, key or ""):
        return None
    return "Control key must be 3–64 characters using only capital letters A–Z, digits 0–9 and hyphens."


def parse_resource_types(text: str) -> list[str]:
    """'aws_s3_bucket, aws_s3_bucket_acl' → ['aws_s3_bucket', 'aws_s3_bucket_acl'] (order kept, duplicates kept so
    the API can report them)."""
    return [t.strip() for t in (text or "").replace("\n", ",").split(",") if t.strip()]


# ----------------------------------------------------------------------------- display fixes (D120)

def coverage_metric(summary: dict[str, Any]) -> tuple[str, str]:
    """(short metric value, caption) for conclusive coverage. The API's full sentence does not fit a metric and was
    cut off with an ellipsis; the figure goes in the metric and the meaning in the caption."""
    cov = summary.get("coverage") or {}
    conclusive, applicable = cov.get("conclusive"), cov.get("applicable")
    if isinstance(conclusive, int) and isinstance(applicable, int) and applicable > 0:
        return f"{conclusive} of {applicable}", "Applicable controls conclusively assessed (PASS or FAIL)."
    return str(cov.get("display") or "N/A"), "No applicable control, so there is nothing to assess."


def upload_limit_mb(settings: dict[str, Any] | None) -> int | None:
    """Streamlit's uploader limit, in its MB (1024 × 1024 bytes), from the API's effective limit. Rounded up so the
    dashboard never blocks a file the API would accept; the API still enforces the exact byte limit. None (Streamlit
    default) when the API settings are unavailable."""
    limit = (settings or {}).get("effective_max_upload_bytes")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        return None
    return max(1, -(-limit // (1024 * 1024)))
