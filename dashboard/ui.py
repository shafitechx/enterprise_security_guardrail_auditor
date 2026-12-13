"""Reusable dashboard components and page copy (product improvement step PI-2, D114).

Pure functions that return HTML or text: no Streamlit, no backend, so they are unit-testable. Any value that can
come from the API is passed through ``html.escape`` before it is placed in HTML, because the caller renders these
strings with ``unsafe_allow_html=True``. ``tests/unit/test_dashboard_ui.py`` feeds markup through every helper and
checks that it comes out escaped.
"""
from __future__ import annotations

from html import escape
from typing import Any

from dashboard import theme

# ----------------------------------------------------------------------------- navigation and page copy

# Workflow order: overview first, then the assess loop, then configuration.
NAV = (
    ("Dashboard", ":material/dashboard:", "Overview · latest risk at a glance"),
    ("New Scan", ":material/upload_file:", "Assess · upload a .tf file"),
    ("Results", ":material/fact_check:", "Assess · findings of one scan"),
    ("History", ":material/history:", "Assess · every past scan"),
    ("Controls", ":material/shield:", "Configure · the security checks"),
    ("Policies", ":material/policy:", "Configure · sets of controls"),
)
PAGES = tuple(name for name, _icon, _caption in NAV)
NAV_ICONS = {name: icon for name, icon, _caption in NAV}
NAV_CAPTIONS = tuple(caption for _name, _icon, caption in NAV)

PAGE_INFO: dict[str, tuple[str, str]] = {
    "Dashboard": (
        "Your most recent scan at a glance: the verdict, the risk score, the highest failed severity and how much "
        "of the policy could be assessed.",
        "- The **verdict** line says whether controls failed, whether the assessment is incomplete, or whether "
        "everything applicable passed.\n"
        "- The **risk score** (0–100) is the share of conclusively assessed control weight that failed. Read it "
        "together with the highest failed severity and the coverage.\n"
        "- Use **Open full results** to see every control, resource and finding for this scan."),
    "New Scan": (
        "Assess one Terraform `.tf` file against an ACTIVE policy. The file is analysed statically: it is never "
        "executed, and its text is never stored.",
        "1. Choose an **ACTIVE policy**. Only its ACTIVE controls are evaluated; INACTIVE or ARCHIVED ones are "
        "listed as skipped.\n"
        "2. Upload exactly **one `.tf` file**: UTF-8 text, not empty, within the upload size limit.\n"
        "3. Select **Run scan**. The assessment runs immediately and is saved to History.\n\n"
        "A file that cannot be parsed is recorded as a FAILED scan, with the error code shown here."),
    "Results": (
        "Everything one scan found: the verdict, how the score was calculated, the outcome of each control, the "
        "result for each resource and the findings with remediation.",
        "- **Control outcomes** have one row per control, which is what the score uses.\n"
        "- **Resource-level results** have one row per control and resource. For an INCONCLUSIVE row, the "
        "explanation says why it could not be decided.\n"
        "- **Findings** are created only for FAIL results, one per failing resource, with remediation. Evidence "
        "is redacted: secret values are masked and no source text is shown."),
    "History": (
        "Every scan, newest first, with the configuration snapshot saved when it ran.",
        "- The **snapshot** records the policy, the controls, their weights and the settings exactly as they were "
        "at scan time, so an old result can still be explained after controls are edited.\n"
        "- FAILED scans (files that could not be parsed) are listed too, with their error code."),
    "Controls": (
        "The reusable security checks. Each control has an evaluator, a severity, a weight used in the risk score, "
        "and remediation advice.",
        "- Filter the list, then pick a control to view or edit it.\n"
        "- The **key, evaluator and resource types** are fixed when a control is created. Name, description, "
        "severity, weight, remediation, parameters and ACTIVE/INACTIVE status can be edited.\n"
        "- **Archiving** is permanent: an archived control is skipped by every scan but stays in history."),
    "Policies": (
        "Named sets of controls. Every scan runs against one ACTIVE policy, and the same control can be reused in "
        "several policies.",
        "- A policy needs at least one control, and at least one ACTIVE control before it can be used for a scan.\n"
        "- The **policy key** is fixed after creation: 3–64 characters, using A–Z, 0–9 and hyphens.\n"
        "- Setting a policy to ARCHIVED is permanent."),
}

GLOSSARY = (
    "**PASS**: the control's condition is met for every in-scope resource.\n\n"
    "**FAIL**: at least one resource violates the control. Each failing resource gets a finding with "
    "remediation.\n\n"
    "**INCONCLUSIVE**: the file does not contain enough literal information to decide (variables, `for_each`, "
    "`dynamic` blocks, unsupported forms). This is never treated as a pass, and it is left out of the score.\n\n"
    "**NOT APPLICABLE**: the file has no resource the control looks at. It is left out of the score.\n\n"
    "**Risk score**: 100 × weight of failed controls ÷ weight of passed and failed controls. N/A when nothing was "
    "conclusively assessed. It is a weighted failure ratio, not a probability or a certification."
)


def nav_label(page: str) -> str:
    return f"{NAV_ICONS.get(page, '')} {page}".strip()


# ----------------------------------------------------------------------------- HTML components (escaped)

def pill(text: Any, colors: tuple[str, str], title: str | None = None) -> str:
    """A rounded label. ``colors`` is a (background, text) pair from ``theme``; both are fixed tokens."""
    background, foreground = colors
    tooltip = f' title="{escape(str(title), quote=True)}"' if title else ""
    return (f'<span{tooltip} style="display:inline-block;padding:2px 10px;border-radius:999px;'
            f'background:{background};color:{foreground};font-weight:600;font-size:0.85rem;'
            f'line-height:1.6;white-space:nowrap">{escape(str(text))}</span>')


def outcome_pill(outcome: str) -> str:
    colors = theme.OUTCOME_PILL.get(outcome, theme.NEUTRAL_PILL)
    return pill(outcome.replace("_", " "), colors)


def status_pill(status: str) -> str:
    return pill(status, theme.STATUS_PILL.get(status, theme.NEUTRAL_PILL))


def severity_pill(severity: str | None, inconclusive: int = 0) -> str:
    """Highest-failed-severity badge (D108, D113). Nothing failed but INCONCLUSIVE present → amber, "incomplete"."""
    sev = str(severity or "None")
    if sev == "None" and inconclusive:
        return pill("No failed controls · assessment incomplete", theme.INCOMPLETE_PILL)
    label = "No failed controls" if sev == "None" else f"Highest failed severity: {sev}"
    return pill(label, theme.SEVERITY_PILL.get(sev, theme.NEUTRAL_PILL))


def kpi_card(label: Any, value: Any, hint: Any = "") -> str:
    """A small figure card: label, large value, optional one-line hint."""
    hint_html = (f'<div style="color:{theme.TEXT_MUTED};font-size:0.8rem;margin-top:2px">{escape(str(hint))}</div>'
                 if hint else "")
    return (f'<div style="background:{theme.SURFACE};border:1px solid {theme.BORDER};border-radius:{theme.RADIUS}px;'
            f'padding:{theme.SPACE["md"]}px">'
            f'<div style="color:{theme.TEXT_MUTED};font-size:0.85rem">{escape(str(label))}</div>'
            f'<div style="color:{theme.TEXT};font-size:1.6rem;font-weight:700;line-height:1.3">{escape(str(value))}'
            f'</div>{hint_html}</div>')


def brand_html() -> str:
    return (f'<div style="font-size:1.35rem;font-weight:700;color:{theme.TEXT}">GuardRail</div>'
            f'<div style="color:{theme.TEXT_MUTED};font-size:0.85rem">Terraform security guardrail auditor</div>')


def api_status_html(health: dict[str, Any] | None) -> str:
    """Sidebar connection indicator. ``health`` is the /health body, or None when the API is unreachable."""
    if health and health.get("status") == "ok":
        return pill(f"API connected · v{health.get('version', '?')}", theme.OUTCOME_PILL["PASS"])
    return pill("API unreachable", theme.OUTCOME_PILL["FAIL"])


# ----------------------------------------------------------------------------- PI-4: Controls and Policies (D116)

# What each evaluator's parameters JSON contains. Field names mirror app/schemas/evaluator_params.py; a test checks
# every top-level schema field is named here, so the hint cannot silently drift from the backend.
PARAMETER_HINTS = {
    "attribute_match": "`attribute` (resource attribute name), `fail_when` {`operator`: equals / not_equals / in / "
                       "not_in, `value`}, `on_missing` (PASS or FAIL when the attribute is absent), optional "
                       "`quantifier` (any / all, for list values).",
    "network_exposure": "`port` (0–65535) and `protocols` (for example \"tcp\", \"6\", \"-1\" for all protocols).",
    "iam_wildcard": "`policy_attributes`: a map from IAM resource type to the attribute holding its policy JSON.",
    "secret_pattern": "`pattern_sets`: one or more of aws_access_key, generic_password_assignment, "
                      "private_key_block. Custom regular expressions are not accepted.",
    "related_resource": "`anchor_type` (for example aws_s3_bucket), `inline` check or null, `companions` (list of "
                        "companion resource checks), `on_missing` (PASS or FAIL when nothing is declared).",
}
POLICY_KEY_RULE = "3–64 characters: capital letters A–Z, digits 0–9 and hyphens. It cannot be changed later."
ARCHIVE_CONTROL_WARNING = ("Archiving is **permanent**. The control will be skipped by every future scan and cannot be "
                           "re-activated. Past scans keep their results. Policies that include it keep the "
                           "reference and report it as skipped.")
ARCHIVE_POLICY_CONFIRM = "I understand that archiving this policy is permanent and it can no longer be used for scans."

# ----------------------------------------------------------------------------- PI-5: Dashboard (D117)

GETTING_STARTED = (
    ("1. Review the controls", "Ten reusable security checks are ready to use. Each has a severity, a weight and "
     "remediation advice.", "Controls", "start-controls"),
    ("2. Pick a policy", "A policy is a named set of controls. AWS-PRODUCTION uses all ten; you can create your own.",
     "Policies", "start-policies"),
    ("3. Scan a Terraform file", "Upload one .tf file. Sample files are in tests/fixtures/: secure.tf, insecure.tf "
     "and ambiguous.tf.", "New Scan", "start-scan"),
)

# ----------------------------------------------------------------------------- PI-7: create a control (D119)

# A valid starting point per evaluator: (resource_types, parameters_json). Each one is accepted by POST /api/controls
# as is (a test creates all five through the API); the user edits it before saving.
CONTROL_TEMPLATES: dict[str, tuple[list[str], dict]] = {
    "attribute_match": (["aws_db_instance"], {
        "attribute": "storage_encrypted", "fail_when": {"operator": "not_equals", "value": True},
        "on_missing": "FAIL"}),
    "network_exposure": (["aws_security_group"], {"port": 5432, "protocols": ["tcp", "6", "-1"]}),
    "iam_wildcard": (["aws_iam_policy"], {"policy_attributes": {"aws_iam_policy": "policy"}}),
    "secret_pattern": (["*"], {"pattern_sets": ["aws_access_key", "private_key_block"]}),
    "related_resource": (["aws_s3_bucket", "aws_s3_bucket_versioning"], {
        "anchor_type": "aws_s3_bucket", "inline": None,
        "companions": [{"type": "aws_s3_bucket_versioning", "kind": "present"}], "on_missing": "FAIL"}),
}
CONTROL_KEY_RULE = "3–64 characters: capital letters A–Z, digits 0–9 and hyphens. Key, evaluator and resource " \
                   "types cannot be changed after creation."
