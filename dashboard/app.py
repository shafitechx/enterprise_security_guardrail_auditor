"""GuardRail Streamlit dashboard (REQUIREMENTS §14.2). Six screens: Dashboard, Controls, Policies, New Scan,
Results and History.

It is an HTTP client of the FastAPI backend ONLY: every read and write goes through ``dashboard.api_client``
(API_BASE_URL, default http://127.0.0.1:8000). It must never import the database layer; this is enforced by
tests/architecture/test_boundaries.py (L10). Run it bound to 127.0.0.1: ``make dashboard``.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import streamlit as st

if __package__ in (None, ""):  # `streamlit run dashboard/app.py` executes this file as a script
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dashboard import ui, views  # noqa: E402
from dashboard.api_client import ApiClient, ApiError  # noqa: E402

PAGES = ui.PAGES  # workflow order: Dashboard, New Scan, Results, History, Controls, Policies (D114)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
STATUSES = ("ACTIVE", "INACTIVE", "ARCHIVED")
EVALUATORS = ("attribute_match", "network_exposure", "iam_wildcard", "secret_pattern", "related_resource")


def show_api_error(err: ApiError) -> None:
    extra = f" (scan {err.scan_id} recorded as FAILED)" if err.scan_id is not None else ""
    st.error(views.error_text(err.code, err.message) + extra)


def call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run one API call; on failure show its error code and message and return None."""
    try:
        return fn(*args, **kwargs)
    except ApiError as err:
        show_api_error(err)
        return None


def page_header(page: str) -> None:
    """Title, one-line purpose and a collapsible "How this page works" for every screen (D114)."""
    purpose, how = ui.PAGE_INFO[page]
    st.header(page)
    st.caption(purpose)
    with st.expander("How this page works"):
        st.markdown(how)


def open_results(scan_id: int) -> None:
    st.session_state["scan_id"] = scan_id
    st.session_state["page"] = "Results"


# ----------------------------------------------------------------------------- shared risk panel

def render_risk_panel(summary: dict[str, Any], key: str) -> None:
    if summary.get("status") == "FAILED":
        st.error(views.error_text(summary.get("error_code") or "FAILED", "The scan failed; no results were stored."))
        return
    level, verdict = views.assessment_banner(summary)
    getattr(st, level)(verdict)  # §9: never a "clean" verdict while any control is INCONCLUSIVE (D113)
    gauge_col, side_col = st.columns([3, 2])
    with gauge_col:
        st.plotly_chart(views.risk_gauge(summary), key=f"gauge-{key}", config={"displayModeBar": False})
    with side_col:
        inconclusive = (summary.get("outcome_counts") or {}).get("INCONCLUSIVE", 0)
        st.markdown(views.severity_badge_html(summary.get("highest_failed_severity"), inconclusive),
                    unsafe_allow_html=True)
        st.metric("Risk score", views.score_text(summary))
        coverage = summary.get("coverage") or {}
        st.metric("Conclusive coverage", coverage.get("display", "–"))
        st.caption(f"Skipped controls (inactive or archived): {summary.get('skipped_count', 0)}")
    st.markdown("**Control outcomes** (each control counted once)")
    st.plotly_chart(views.outcome_chart(summary.get("outcome_counts") or {}), key=f"outcomes-{key}",
                    config={"displayModeBar": False})
    st.caption(" · ".join(f"{views.outcome_label(o)}: {(summary.get('outcome_counts') or {}).get(o, 0)}"
                          for o in views.OUTCOME_ORDER))
    st.info(views.score_explanation(summary))


# ----------------------------------------------------------------------------- pages

def page_dashboard(api: ApiClient) -> None:
    page_header("Dashboard")
    scans = call(api.list_scans)
    if scans is None:
        return
    if not scans:
        st.info("No scans yet. Run one from **New Scan**.")
        return
    latest = scans[0]
    summary = latest.get("summary") or {}
    st.subheader(f"Latest scan #{latest['scan_id']}: {latest['filename']}")
    st.write(f"Policy **{summary.get('policy_key', latest.get('policy_id'))}** "
             f"({summary.get('policy_name', '')}) · {latest.get('completed_at') or latest.get('created_at')} UTC "
             f"· status {latest['status']}")
    render_risk_panel({**summary, "status": latest["status"], "error_code": latest.get("error_code")}, "dashboard")
    st.button("Open full results", on_click=open_results, args=(latest["scan_id"],), key="open-latest")


def page_controls(api: ApiClient) -> None:
    page_header("Controls")
    cols = st.columns(4)
    name = cols[0].text_input("Name contains", key="flt-name")
    evaluator = cols[1].selectbox("Evaluator", ("",) + EVALUATORS, key="flt-eval")
    severity = cols[2].selectbox("Severity", ("",) + SEVERITIES, key="flt-sev")
    status = cols[3].selectbox("Status", ("",) + STATUSES, key="flt-status")
    controls = call(api.list_controls, name=name, evaluator_type=evaluator, severity=severity, status=status)
    if controls is None:
        return
    st.dataframe([{"ID": c["id"], "Key": c["control_key"], "Name": c["name"], "Evaluator": c["evaluator_type"],
                   "Severity": c["severity"], "Weight": c["risk_weight"], "Status": c["status"]} for c in controls],
                 hide_index=True)
    if not controls:
        st.info("No controls match the filters.")
        return
    by_label = {f"{c['control_key']} (#{c['id']}, {c['status']})": c for c in controls}
    control = by_label[st.selectbox("View / edit control", list(by_label), key="ctl-pick")]
    if control["status"] == "ARCHIVED":
        st.warning("This control is ARCHIVED: it is skipped by every scan and cannot be edited.")
    st.write(control["description"])
    st.markdown(f"**Remediation:** {control['remediation']}")
    st.caption(f"Resource types: {', '.join(control['resource_types'])} · evaluator {control['evaluator_type']} "
               f"(key, evaluator and resource types are immutable)")
    with st.form(f"edit-control-{control['id']}"):
        new_name = st.text_input("Name", control["name"])
        new_desc = st.text_area("Description", control["description"])
        new_sev = st.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(control["severity"]))
        new_weight = st.number_input("Risk weight", min_value=0.01, value=float(control["risk_weight"]))
        new_status = st.selectbox("Status", STATUSES, index=STATUSES.index(control["status"]))
        new_rem = st.text_area("Remediation", control["remediation"])
        params_text = st.text_area("Parameters (JSON)", json.dumps(control["parameters_json"], indent=2),
                                   height=220)
        submitted = st.form_submit_button("Save changes")
    if submitted:
        params, problem = views.parse_parameters(params_text)
        if problem:
            st.error(problem)
        else:
            changes = {"name": new_name, "description": new_desc, "severity": new_sev, "risk_weight": new_weight,
                       "status": new_status, "remediation": new_rem, "parameters_json": params}
            if call(api.update_control, control["id"], changes) is not None:
                st.success(f"Saved {control['control_key']}.")
    if control["status"] != "ARCHIVED" and st.button("Archive this control", key=f"archive-{control['id']}"):
        if call(api.archive_control, control["id"]) is not None:
            st.success(f"{control['control_key']} archived. Scans will skip it; it stays in history.")


def _policy_form(form_key: str, controls: list[dict[str, Any]], policy: dict[str, Any] | None) -> dict | None:
    labels = {f"{c['control_key']} ({c['status']})": c["id"] for c in controls}
    selected = [lbl for lbl, cid in labels.items() if policy and cid in policy["control_ids"]]
    with st.form(form_key):
        key = st.text_input("Policy key", policy["policy_key"] if policy else "", disabled=policy is not None)
        name = st.text_input("Name", policy["name"] if policy else "")
        desc = st.text_area("Description", policy["description"] if policy else "")
        status_options = STATUSES if policy else STATUSES[:2]
        status = st.selectbox("Status", status_options,
                              index=status_options.index(policy["status"]) if policy else 0)
        chosen = st.multiselect("Controls", list(labels), default=selected)
        if not st.form_submit_button("Save policy" if policy else "Create policy"):
            return None
    payload: dict[str, Any] = {"name": name, "description": desc, "status": status,
                               "control_ids": [labels[c] for c in chosen]}
    if policy is None:
        payload["policy_key"] = key
    return payload


def page_policies(api: ApiClient) -> None:
    page_header("Policies")
    policies = call(api.list_policies)
    controls = call(api.list_controls)
    if policies is None or controls is None:
        return
    st.dataframe([{"ID": p["id"], "Key": p["policy_key"], "Name": p["name"], "Status": p["status"],
                   "Controls": ", ".join(c["control_key"] for c in p["controls"])} for p in policies],
                 hide_index=True)
    if policies:
        by_label = {f"{p['policy_key']} (#{p['id']}, {p['status']})": p for p in policies}
        policy = by_label[st.selectbox("View / edit policy", list(by_label), key="pol-pick")]
        payload = _policy_form(f"edit-policy-{policy['id']}", controls, policy)
        if payload is not None and call(api.update_policy, policy["id"], payload) is not None:
            st.success(f"Saved {policy['policy_key']}.")
    with st.expander("Create a policy"):
        payload = _policy_form("create-policy", controls, None)
        if payload is not None and (created := call(api.create_policy, payload)) is not None:
            st.success(f"Created {created['policy_key']}.")


def page_new_scan(api: ApiClient) -> None:
    page_header("New Scan")
    policies = call(api.list_policies)
    if policies is None:
        return
    active = {f"{p['policy_key']}: {p['name']}": p["id"] for p in policies if p["status"] == "ACTIVE"}
    if not active:
        st.warning("No ACTIVE policy. Activate one under **Policies** first.")
        return
    policy_label = st.selectbox("Policy (ACTIVE only)", list(active), key="scan-policy")
    upload = st.file_uploader("Terraform file (.tf)", type=["tf"], key="scan-file")
    if st.button("Run scan", type="primary", disabled=upload is None, key="scan-run"):
        summary = call(api.create_scan, upload.name, upload.getvalue(), active[policy_label])
        if summary is not None:
            st.session_state["scan_id"] = summary["scan_id"]
            st.success(f"Scan #{summary['scan_id']} completed.")
            render_risk_panel(summary, "new-scan")
            st.button("Open full results", on_click=open_results, args=(summary["scan_id"],), key="open-new")


def _scan_picker(api: ApiClient, label: str, key: str) -> int | None:
    scans = call(api.list_scans)
    if not scans:
        if scans == []:
            st.info("No scans yet. Run one from **New Scan**.")
        return None
    ids = [s["scan_id"] for s in scans]
    names = {s["scan_id"]: f"#{s['scan_id']} {s['filename']} · {s['status']} · {s['created_at']}" for s in scans}
    current = st.session_state.get("scan_id")
    return st.selectbox(label, ids, index=ids.index(current) if current in ids else 0,
                        format_func=names.get, key=key)


def page_results(api: ApiClient) -> None:
    page_header("Results")
    scan_id = _scan_picker(api, "Scan", "results-pick")
    if scan_id is None:
        return
    st.session_state["scan_id"] = scan_id
    detail = call(api.get_scan, scan_id)
    if detail is None:
        return
    summary = {**(detail.get("summary") or {}), "status": detail["status"], "error_code": detail.get("error_code")}
    render_risk_panel(summary, f"results-{scan_id}")
    if detail["status"] != "COMPLETED":
        return

    st.subheader("Control outcomes (one row per control)")
    st.caption("One row per control. INCONCLUSIVE and NOT_APPLICABLE controls are excluded from the score.")
    st.dataframe(views.aggregate_rows(detail["aggregates"], detail.get("snapshot")), hide_index=True)
    if detail.get("skipped"):
        st.markdown("**Skipped controls**")
        st.dataframe([{"Control": s["control_key"], "Reason": s["reason"]} for s in detail["skipped"]],
                     hide_index=True)

    st.subheader("Resource-level results")
    st.caption("One row per control and resource. Evidence is redacted and allow-listed; "
               "for INCONCLUSIVE rows the explanation is the reason.")
    st.dataframe(views.result_rows(detail["results"]), hide_index=True)

    findings = call(api.get_findings, scan_id)
    st.subheader(f"Findings ({len(findings or [])})")
    if findings:
        st.dataframe(views.finding_rows(findings), hide_index=True)
        for f in findings:
            with st.expander(f"{f['severity']} · {f['control_key']} · {f['resource_address']}"):
                st.markdown(f"**{f['title']}**")
                st.markdown(f"**Remediation:** {f['remediation']}")
                st.code(views.evidence_text(f.get("evidence")) or "{}", language="json")
    elif findings == []:
        level, message = views.no_findings_message(summary)
        getattr(st, level)(message)


def page_history(api: ApiClient) -> None:
    page_header("History")
    scans = call(api.list_scans)
    if scans is None:
        return
    if not scans:
        st.info("No scans yet.")
        return
    st.dataframe([{
        "Scan": s["scan_id"], "File": s["filename"], "Policy": (s.get("summary") or {}).get("policy_key"),
        "Status": s["status"], "Risk score": views.score_text(s.get("summary") or {}),
        "Assessment": views.assessment_label(s.get("summary") or {}, s["status"]),
        "Error": s.get("error_code") or "", "Created (UTC)": s["created_at"],
    } for s in scans], hide_index=True)
    scan_id = _scan_picker(api, "Scan detail", "history-pick")
    if scan_id is None:
        return
    detail = call(api.get_scan, scan_id)
    if detail is None:
        return
    st.write(f"SHA-256 `{detail['sha256']}` · {detail['byte_size']} bytes · status {detail['status']}")
    st.button("Open in Results", on_click=open_results, args=(scan_id,), key="history-open")
    st.markdown("**Saved snapshot** (configuration as it was when the scan ran)")
    st.json(detail.get("snapshot") or {}, expanded=False)


RENDERERS: dict[str, Callable[[ApiClient], None]] = {
    "Dashboard": page_dashboard, "Controls": page_controls, "Policies": page_policies,
    "New Scan": page_new_scan, "Results": page_results, "History": page_history,
}


def render_sidebar(api: ApiClient) -> str:
    """Brand, workflow navigation (one radio keyed "page", so links such as "Open full results" keep working),
    API connection status and a glossary of outcomes (D114)."""
    with st.sidebar:
        st.markdown(ui.brand_html(), unsafe_allow_html=True)
        page = st.radio("Navigate", PAGES, key="page", format_func=ui.nav_label, captions=ui.NAV_CAPTIONS)
        st.divider()
        try:
            health = api.health()
        except ApiError:
            health = None
        st.markdown(ui.api_status_html(health), unsafe_allow_html=True)
        st.caption(f"API: {api.base_url}\n\nLocal-only, no authentication. Never expose it on a network.")
        with st.expander("What do the outcomes mean?"):
            st.markdown(ui.GLOSSARY)
    return page


def main() -> None:
    st.set_page_config(page_title="GuardRail", page_icon=":material/shield:", layout="wide",
                       initial_sidebar_state="expanded")
    api = ApiClient()
    page = render_sidebar(api)
    RENDERERS[page](api)


main()
