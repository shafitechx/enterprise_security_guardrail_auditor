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

from dashboard import theme, ui, views  # noqa: E402
from dashboard.api_client import ApiClient, ApiError, api_base_url, shared_client  # noqa: E402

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


def flash(level: str, message: str) -> None:
    """Show ``message`` after the rerun that refreshes the page with the saved data (D116)."""
    st.session_state["flash"] = (level, message)
    st.rerun()


def show_flash() -> None:
    level, message = st.session_state.pop("flash", (None, None))
    if level:
        getattr(st, level)(message)


def page_header(page: str) -> None:
    """Title, one-line purpose and a collapsible "How this page works" for every screen (D114)."""
    purpose, how = ui.PAGE_INFO[page]
    st.header(page)
    st.caption(purpose)
    with st.expander("How this page works"):
        st.markdown(how)


def go_to(page: str) -> None:
    st.session_state["page"] = page


def open_results(scan_id: int) -> None:
    st.session_state["scan_id"] = scan_id
    st.session_state["page"] = "Results"


# ----------------------------------------------------------------------------- shared risk panel

def render_risk_panel(summary: dict[str, Any], key: str, explain: bool = True) -> None:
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
        coverage_value, coverage_note = views.coverage_metric(summary)
        st.metric("Conclusive coverage", coverage_value)
        st.caption(coverage_note)
        st.caption(f"Skipped controls (inactive or archived): {summary.get('skipped_count', 0)}")
    st.markdown("**Control outcomes** (each control counted once)")
    st.plotly_chart(views.outcome_chart(summary.get("outcome_counts") or {}), key=f"outcomes-{key}",
                    config={"displayModeBar": False})
    st.caption(" · ".join(f"{views.outcome_label(o)}: {(summary.get('outcome_counts') or {}).get(o, 0)}"
                          for o in views.OUTCOME_ORDER))
    if explain:
        st.info(views.score_explanation(summary))


# ----------------------------------------------------------------------------- pages

def page_dashboard(api: ApiClient) -> None:
    """KPI row, the latest completed scan (a newer FAILED scan is reported, not shown as the result), recent scans,
    and a getting-started path when nothing has been scanned yet (D117)."""
    page_header("Dashboard")
    scans = call(api.list_scans)
    if scans is None:
        return
    controls = call(api.list_controls) or []
    policies = call(api.list_policies) or []
    kpis = views.dashboard_kpis(scans, controls, policies)
    for col, (label, value, hint) in zip(st.columns(len(kpis)), kpis):
        col.markdown(ui.kpi_card(label, value, hint), unsafe_allow_html=True)

    if not scans:
        st.info("No scans yet. Run one from **New Scan**.")
        st.subheader("Getting started")
        steps = st.columns(3)
        for col, (title, text, page, key) in zip(steps, ui.GETTING_STARTED):
            with col:
                st.markdown(f"**{title}**")
                st.caption(text)
                st.button(f"Go to {page}", on_click=go_to, args=(page,), key=key)
        return

    latest, completed = scans[0], views.latest_completed(scans)
    if latest["status"] == "FAILED":
        st.warning(f"The most recent scan #{latest['scan_id']} (`{latest['filename']}`) failed with "
                   f"**{latest.get('error_code') or 'FAILED'}**: the file could not be parsed, so no results were "
                   f"stored." + (" Showing the latest completed scan instead." if completed else ""))
    if completed is not None:
        summary = completed.get("summary") or {}
        prefix = "Latest scan" if completed is latest else "Latest completed scan"
        st.subheader(f"{prefix} #{completed['scan_id']}: {completed['filename']}")
        st.caption(f"Policy {summary.get('policy_key', completed.get('policy_id'))}: "
                   f"{views.md_escape(summary.get('policy_name', ''))} · "
                   f"{views.format_timestamp(completed.get('completed_at') or completed.get('created_at'))}")
        render_risk_panel({**summary, "status": completed["status"], "error_code": completed.get("error_code")},
                          "dashboard")
        st.button("Open full results", on_click=open_results, args=(completed["scan_id"],), key="open-latest",
                  type="primary")

    st.subheader("Recent scans")
    st.dataframe(views.scan_rows(scans[:5]), hide_index=True)
    if len(scans) > 5:
        st.caption(f"Showing the 5 most recent of {len(scans)} scans.")
    st.button("Open History", on_click=go_to, args=("History",), key="open-history")


def page_controls(api: ApiClient) -> None:
    """Filter the list, view a control, edit it, or archive it after an explicit confirmation (D116)."""
    page_header("Controls")
    show_flash()
    if st.session_state.get("ctl-create"):
        render_create_control(api)
        return
    st.button("New control", key="ctl-new", on_click=set_create_mode, args=(True,), icon=":material/add:")
    cols = st.columns(4)
    name = cols[0].text_input("Name contains", key="flt-name")
    evaluator = cols[1].selectbox("Evaluator", ("",) + EVALUATORS, key="flt-eval",
                                  format_func=lambda v: v or "All evaluators")
    severity = cols[2].selectbox("Severity", ("",) + SEVERITIES, key="flt-sev",
                                 format_func=lambda v: v or "All severities")
    status = cols[3].selectbox("Status", ("",) + STATUSES, key="flt-status", format_func=lambda v: v or "All statuses")
    controls = call(api.list_controls, name=name, evaluator_type=evaluator, severity=severity, status=status)
    policies = call(api.list_policies) or []
    if controls is None:
        return
    st.caption(f"{len(controls)} control(s) shown.")
    st.dataframe([{"ID": c["id"], "Key": c["control_key"], "Name": c["name"], "Evaluator": c["evaluator_type"],
                   "Severity": c["severity"], "Weight": c["risk_weight"], "Status": c["status"]} for c in controls],
                 hide_index=True)
    if not controls:
        st.info("No controls match the filters. Clear a filter to see more.")
        return

    by_id = {c["id"]: c for c in controls}
    control = by_id[st.selectbox("Control", list(by_id), key="ctl-pick",
                                 format_func=lambda i: f"{by_id[i]['control_key']}: {by_id[i]['name']}")]
    st.subheader(control["control_key"])
    st.markdown(ui.status_pill(control["status"]) + " " + ui.pill(control["severity"],
                theme_pill(control["severity"])), unsafe_allow_html=True)
    st.markdown(views.md_escape(control["description"]))
    used_in = views.policies_using(control["id"], policies)
    st.markdown(f"**Evaluator:** `{control['evaluator_type']}` · **Resource types:** "
                f"{', '.join(f'`{t}`' for t in control['resource_types'])} · **Weight:** "
                f"{views._num(control['risk_weight'])} · **Used in policies:** {', '.join(used_in) or 'none'}")
    st.markdown(f"**Remediation:** {control['remediation']}")
    st.caption("The key, evaluator and resource types are fixed when a control is created.")

    if control["status"] == "ARCHIVED":
        st.info("This control is ARCHIVED: every scan skips it and it cannot be edited or re-activated. Past scans "
                "keep their results.")
        st.json(control["parameters_json"], expanded=False)
        return

    with st.expander("Edit this control", expanded=True):
        status_options = views.control_status_options(control["status"])
        with st.form(f"edit-control-{control['id']}"):
            new_name = st.text_input("Name", control["name"])
            new_desc = st.text_area("Description", control["description"])
            c1, c2, c3 = st.columns(3)
            new_sev = c1.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(control["severity"]))
            new_weight = c2.number_input("Risk weight", min_value=0.01, max_value=views.MAX_RISK_WEIGHT,
                                         value=float(control["risk_weight"]),
                                         help="Used in the risk score. Changing the severity does not change it.")
            new_status = c3.selectbox("Status", status_options, index=status_options.index(control["status"]),
                                      help="INACTIVE controls are skipped by scans. Archiving is a separate, "
                                           "permanent action below.")
            new_rem = st.text_area("Remediation", control["remediation"])
            params_text = st.text_area("Parameters (JSON)", json.dumps(control["parameters_json"], indent=2),
                                       height=220, help=ui.PARAMETER_HINTS.get(control["evaluator_type"]))
            st.caption("Parameters: " + ui.PARAMETER_HINTS.get(control["evaluator_type"], ""))
            submitted = st.form_submit_button("Save changes", type="primary")
        if submitted:
            params, problem = views.parse_parameters(params_text)
            if problem:
                st.error(problem)
            else:
                changes = {"name": new_name, "description": new_desc, "severity": new_sev, "risk_weight": new_weight,
                           "status": new_status, "remediation": new_rem, "parameters_json": params}
                if call(api.update_control, control["id"], changes) is not None:
                    flash("success", f"Saved {control['control_key']}.")

    pending = st.session_state.get("confirm-archive") == control["id"]
    if not pending:
        if st.button("Archive this control…", key=f"archive-{control['id']}"):
            st.session_state["confirm-archive"] = control["id"]
            st.rerun()
    else:
        st.warning(ui.ARCHIVE_CONTROL_WARNING)
        b1, b2 = st.columns([1, 4])
        if b1.button("Yes, archive it", type="primary", key=f"archive-confirm-{control['id']}"):
            st.session_state.pop("confirm-archive", None)
            if call(api.archive_control, control["id"]) is not None:
                flash("success", f"{control['control_key']} archived. Scans will skip it; it stays in history.")
        if b2.button("Cancel", key=f"archive-cancel-{control['id']}"):
            st.session_state.pop("confirm-archive", None)
            st.rerun()


def set_create_mode(on: bool) -> None:
    st.session_state["ctl-create"] = on


def render_create_control(api: ApiClient) -> None:
    """Create a control from a valid per-evaluator template (D119). The key is checked locally; everything else
    (evaluator, parameters, resource-type scope, duplicates) is validated by the API and its error shown as is."""
    st.subheader("New control")
    st.caption(ui.CONTROL_KEY_RULE)
    evaluator = st.selectbox("Evaluator", EVALUATORS, key="new-evaluator",
                             help="Choosing an evaluator fills in a valid example for resource types and parameters.")
    types, params = ui.CONTROL_TEMPLATES[evaluator]
    st.caption("Parameters: " + ui.PARAMETER_HINTS[evaluator])
    with st.form("create-control"):
        key = st.text_input("Control key", placeholder="TF-AWS-MY-CHECK", key="new-key")
        name = st.text_input("Name", key="new-name")
        desc = st.text_area("Description", key="new-desc")
        rtypes = st.text_input("Resource types (comma-separated)", ", ".join(types), key=f"new-types-{evaluator}",
                               help='Terraform resource types this control looks at. File-scoped secret scanning '
                                    'uses "*".')
        c1, c2, c3 = st.columns(3)
        severity = c1.selectbox("Severity", SEVERITIES, index=1, key="new-sev")
        use_default = c2.checkbox("Use the severity's default weight", value=True, key="new-default-weight")
        weight = c2.number_input("Risk weight", min_value=0.01, max_value=views.MAX_RISK_WEIGHT, value=5.0,
                                 key="new-weight", help="Used only when the default-weight box is cleared.")
        status = c3.selectbox("Status", ("ACTIVE", "INACTIVE"), key="new-status")
        remediation = st.text_area("Remediation", key="new-rem")
        params_text = st.text_area("Parameters (JSON)", json.dumps(params, indent=2), height=220,
                                   key=f"new-params-{evaluator}")
        submitted = st.form_submit_button("Create control", type="primary")
    st.button("Cancel", on_click=set_create_mode, args=(False,), key="ctl-new-cancel")
    if not submitted:
        return
    if problem := views.control_key_problem(key):
        st.error(problem)
        return
    parsed, problem = views.parse_parameters(params_text)
    if problem:
        st.error(problem)
        return
    payload: dict[str, Any] = {"control_key": key, "name": name, "description": desc,
                               "resource_types": views.parse_resource_types(rtypes), "evaluator_type": evaluator,
                               "parameters_json": parsed, "severity": severity, "remediation": remediation,
                               "status": status}
    if not use_default:
        payload["risk_weight"] = weight
    if (created := call(api.create_control, payload)) is not None:
        st.session_state["ctl-create"] = False
        flash("success", f"Created {created['control_key']} (weight {views._num(created['risk_weight'])}).")


def theme_pill(severity: str) -> tuple[str, str]:
    return theme.SEVERITY_PILL.get(severity, theme.NEUTRAL_PILL)


def _policy_form(form_key: str, controls: list[dict[str, Any]], policy: dict[str, Any] | None) -> dict | None:
    """Create (policy None) or edit form. Returns the payload to send, or None. Local checks: key format and the
    archive confirmation; everything else is validated by the API, whose error is shown as is."""
    options = views.policy_control_options(controls, policy)
    selected = [cid for cid in options if policy and cid in policy["control_ids"]]
    status_options = views.policy_status_options(policy["status"]) if policy else STATUSES[:2]
    with st.form(form_key):
        key = st.text_input("Policy key", policy["policy_key"] if policy else "", disabled=policy is not None,
                            help=ui.POLICY_KEY_RULE, placeholder="AWS-MY-POLICY")
        name = st.text_input("Name", policy["name"] if policy else "")
        desc = st.text_area("Description", policy["description"] if policy else "")
        status = st.selectbox("Status", status_options,
                              index=status_options.index(policy["status"]) if policy else 0)
        chosen = st.multiselect("Controls", list(options), default=selected, format_func=options.get,
                                help="Choose at least one control. Archived controls cannot be newly added.")
        confirm = st.checkbox(ui.ARCHIVE_POLICY_CONFIRM) if policy else False
        if not st.form_submit_button("Save policy" if policy else "Create policy", type="primary"):
            return None
    if policy is None and (problem := views.policy_key_problem(key)):
        st.error(problem)
        return None
    if policy is not None and status == "ARCHIVED" and not confirm:
        st.error("To archive this policy, tick the confirmation box. Archiving is permanent.")
        return None
    payload: dict[str, Any] = {"name": name, "description": desc, "status": status, "control_ids": list(chosen)}
    if policy is None:
        payload["policy_key"] = key
    return payload


def page_policies(api: ApiClient) -> None:
    """List with readiness, view/edit one policy, create a new one (D116)."""
    page_header("Policies")
    show_flash()
    policies = call(api.list_policies)
    controls = call(api.list_controls)
    if policies is None or controls is None:
        return
    st.dataframe(views.policy_rows(policies), hide_index=True,
                 column_config={"Control keys": st.column_config.TextColumn(width="large")})
    if policies:
        by_id = {p["id"]: p for p in policies}
        policy = by_id[st.selectbox("Policy", list(by_id), key="pol-pick",
                                    format_func=lambda i: f"{by_id[i]['policy_key']}: {by_id[i]['name']}")]
        st.subheader(f"Edit {policy['policy_key']}")
        st.markdown(ui.status_pill(policy["status"]), unsafe_allow_html=True)
        active = [c for c in policy["controls"] if c["status"] == "ACTIVE"]
        if policy["status"] == "ARCHIVED":
            st.info("This policy is ARCHIVED: it can no longer be used for scans. Past scans keep their results.")
        else:
            if not active:
                st.warning("This policy has no ACTIVE control, so it cannot be used for a scan.")
            elif policy["status"] != "ACTIVE":
                st.info("This policy is INACTIVE: set it to ACTIVE to use it for scans.")
            payload = _policy_form(f"edit-policy-{policy['id']}", controls, policy)
            if payload is not None and call(api.update_policy, policy["id"], payload) is not None:
                flash("success", f"Saved {policy['policy_key']}.")
    with st.expander("Create a policy"):
        st.caption("Policy key: " + ui.POLICY_KEY_RULE)
        payload = _policy_form("create-policy", controls, None)
        if payload is not None and (created := call(api.create_policy, payload)) is not None:
            flash("success", f"Created {created['policy_key']}.")


def page_new_scan(api: ApiClient) -> None:
    """Choose a policy (with a preview of what will run), upload one .tf file, run. The last result stays on the
    page until the next scan (D115)."""
    page_header("New Scan")
    policies = call(api.list_policies)
    controls = call(api.list_controls)
    if policies is None or controls is None:
        return
    active = {f"{p['policy_key']}: {p['name']}": p for p in policies if p["status"] == "ACTIVE"}
    if not active:
        st.warning("No ACTIVE policy. Activate one under **Policies** first.")
        return

    st.subheader("1. Choose a policy")
    policy = active[st.selectbox("Policy (ACTIVE only)", list(active), key="scan-policy")]
    preview = views.policy_preview(policy, controls)
    if policy.get("description"):
        st.caption(views.md_escape(policy["description"]))
    if preview["can_scan"]:
        st.markdown(f"**{len(preview['active'])} ACTIVE control(s)** will be evaluated "
                    f"(total weight {views._num(preview['total_weight'])}).")
        with st.expander("Controls in this policy"):
            st.dataframe(preview["active"], hide_index=True)
            if preview["skipped"]:
                st.caption("Skipped (not evaluated): " + ", ".join(preview["skipped"]))
    else:
        st.warning("This policy has no ACTIVE control, so it cannot be used for a scan. Activate a control under "
                   "**Controls** or edit the policy under **Policies**.")

    st.subheader("2. Upload a Terraform file")
    settings = call(api.get_settings)
    st.caption(views.upload_rules(settings))
    upload = st.file_uploader("Terraform file (.tf)", type=["tf"], key="scan-file",
                              max_upload_size=views.upload_limit_mb(settings))

    st.subheader("3. Run the assessment")
    if st.button("Run scan", type="primary", disabled=upload is None or not preview["can_scan"], key="scan-run"):
        st.session_state.pop("new-scan-result", None)
        with st.spinner(f"Assessing {upload.name} against {policy['policy_key']}…"):
            summary = call(api.create_scan, upload.name, upload.getvalue(), policy["id"])
        if summary is not None:
            st.session_state["scan_id"] = summary["scan_id"]
            st.session_state["new-scan-result"] = summary
    result = st.session_state.get("new-scan-result")
    if result is not None:
        st.success(f"Scan #{result['scan_id']} completed.")
        st.caption(f"{result.get('filename', '')} · policy {result.get('policy_key', '')} · "
                   f"{views.format_timestamp(result.get('completed_at'))}")
        render_risk_panel(result, f"new-scan-{result['scan_id']}")
        st.button("Open full results", on_click=open_results, args=(result["scan_id"],), key="open-new",
                  type="primary")


def _scan_picker(api: ApiClient, label: str, key: str) -> int | None:
    scans = call(api.list_scans)
    if not scans:
        if scans == []:
            st.info("No scans yet. Run one from **New Scan**.")
        return None
    ids = [s["scan_id"] for s in scans]
    names = {s["scan_id"]: (f"#{s['scan_id']} · {s['filename']} · {(s.get('summary') or {}).get('policy_key', '')} · "
                            f"{s['status']} · {views.format_timestamp(s['created_at'])}") for s in scans}
    current = st.session_state.get("scan_id")
    return st.selectbox(label, ids, index=ids.index(current) if current in ids else 0,
                        format_func=names.get, key=key)


def page_results(api: ApiClient) -> None:
    """One scan: verdict and risk panel, then tabs. The aggregate (per-control) and resource-level views stay
    separate, findings are shown once with readable evidence, and the score has its own explanation tab (D115)."""
    page_header("Results")
    scan_id = _scan_picker(api, "Scan", "results-pick")
    if scan_id is None:
        return
    st.session_state["scan_id"] = scan_id
    detail = call(api.get_scan, scan_id)
    if detail is None:
        return
    summary = {**(detail.get("summary") or {}), "status": detail["status"], "error_code": detail.get("error_code")}
    st.caption(f"Scan #{scan_id} · file `{detail.get('filename', '')}` · policy "
               f"{views.md_escape(summary.get('policy_key', ''))} · "
               f"{views.format_timestamp(detail.get('completed_at') or detail.get('created_at'))} · "
               f"SHA-256 `{str(detail.get('sha256', ''))[:12]}…`")
    render_risk_panel(summary, f"results-{scan_id}", explain=False)
    if detail["status"] != "COMPLETED":
        return

    findings = call(api.get_findings, scan_id)
    tab_controls, tab_resources, tab_findings, tab_score = st.tabs([
        f"Control outcomes ({len(detail['aggregates'])})", f"Resource results ({len(detail['results'])})",
        f"Findings ({len(findings or [])})", "How the score is calculated"])

    with tab_controls:
        st.subheader("Control outcomes (one row per control)")
        st.caption("This is the view the risk score uses: one outcome per control, however many resources it "
                   "covers. INCONCLUSIVE and NOT APPLICABLE controls are left out of the score.")
        st.dataframe(views.aggregate_rows(detail["aggregates"], detail.get("snapshot")), hide_index=True,
                     column_config={"Reason": st.column_config.TextColumn(width="large")})
        if detail.get("skipped"):
            st.markdown("**Skipped controls** (inactive or archived when the scan ran; not evaluated)")
            st.dataframe([{"Control": s["control_key"], "Reason": s["reason"]} for s in detail["skipped"]],
                         hide_index=True)

    with tab_resources:
        st.subheader("Resource-level results")
        st.caption("One row per control and resource. For INCONCLUSIVE rows the explanation says why the file did "
                   "not contain enough to decide. Evidence is redacted.")
        results = detail["results"]
        f1, f2, f3 = st.columns([2, 2, 2])
        outcomes = f1.multiselect("Outcome", views.OUTCOME_ORDER, default=list(views.OUTCOME_ORDER),
                                  format_func=lambda o: o.replace("_", " "), key=f"res-outcome-{scan_id}")
        keys = sorted({r["control_key"] for r in results})
        control = f2.selectbox("Control", ["All controls", *keys], key=f"res-control-{scan_id}")
        query = f3.text_input("Resource contains", key=f"res-query-{scan_id}")
        shown = views.filter_results(results, outcomes, None if control == "All controls" else control, query)
        st.caption(f"Showing {len(shown)} of {len(results)} results.")
        st.dataframe(views.result_rows(shown), hide_index=True,
                     column_config={"Explanation / reason": st.column_config.TextColumn(width="large")})

    with tab_findings:
        st.subheader(f"Findings ({len(findings or [])})")
        if findings:
            st.caption("One finding per failing resource, most severe first. Evidence is redacted: secret values are "
                       "masked and no source text is shown.")
            g1, g2 = st.columns(2)
            severities = g1.multiselect("Severity", views.SEVERITY_ORDER, default=list(views.SEVERITY_ORDER),
                                        key=f"fnd-sev-{scan_id}")
            fkeys = sorted({f["control_key"] for f in findings})
            fcontrol = g2.selectbox("Control", ["All controls", *fkeys], key=f"fnd-control-{scan_id}")
            shown_f = views.filter_findings(findings, severities, None if fcontrol == "All controls" else fcontrol)
            st.caption(f"Showing {len(shown_f)} of {len(findings)} findings.")
            for f in shown_f:
                with st.expander(f"{f['severity']} · {f['control_key']} · {f['resource_address']}"):
                    st.markdown(f"**{views.md_escape(f['title'])}**")
                    if f.get("description"):
                        st.markdown(views.md_escape(f["description"]))
                    st.markdown(f"**Resource:** `{f['resource_address']}` · **Severity:** {f['severity']} · "
                                f"**Weight used:** {views._num(f.get('weight_used'))}")
                    evidence = views.evidence_markdown(f.get("evidence"))
                    st.markdown("**Evidence (redacted)**\n\n" + (evidence or "_No evidence recorded._"))
                    st.markdown(f"**Remediation:** {f['remediation']}")
        elif findings == []:
            level, message = views.no_findings_message(summary)
            getattr(st, level)(message)

    with tab_score:
        st.subheader("How the score is calculated")
        st.markdown(views.score_formula_markdown(summary))
        st.dataframe(views.score_breakdown_rows(detail["aggregates"]), hide_index=True)
        st.info(views.score_explanation(summary))


def page_history(api: ApiClient) -> None:
    """Every scan with filters, then one scan's saved snapshot as readable tables, with each control's weight and
    status at scan time next to its current values (D117)."""
    page_header("History")
    scans = call(api.list_scans)
    if scans is None:
        return
    if not scans:
        st.info("No scans yet.")
        return
    f1, f2, f3 = st.columns(3)
    status = f1.selectbox("Status", ("", "COMPLETED", "FAILED"), key="hist-status",
                          format_func=lambda v: v or "All statuses")
    policy_keys = sorted({(s.get("summary") or {}).get("policy_key") or "" for s in scans} - {""})
    policy = f2.selectbox("Policy", ("", *policy_keys), key="hist-policy", format_func=lambda v: v or "All policies")
    query = f3.text_input("File name contains", key="hist-query")
    shown = views.filter_scans(scans, status, policy, query)
    st.caption(f"Showing {len(shown)} of {len(scans)} scans, newest first.")
    st.dataframe(views.scan_rows(shown), hide_index=True)

    st.subheader("Scan detail")
    scan_id = _scan_picker(api, "Scan", "history-pick")
    if scan_id is None:
        return
    detail = call(api.get_scan, scan_id)
    if detail is None:
        return
    summary = detail.get("summary") or {}
    st.markdown(ui.status_pill(detail["status"]) + " " +
                ui.pill(views.assessment_label(summary, detail["status"]), theme.NEUTRAL_PILL),
                unsafe_allow_html=True)
    if detail["status"] == "FAILED":
        st.warning(f"This scan failed with **{detail.get('error_code') or 'FAILED'}**: the file could not be parsed, "
                   f"so no results were stored. The snapshot below still records what the scan was run with.")
    else:
        st.button("Open in Results", on_click=open_results, args=(scan_id,), key="history-open")

    st.markdown("**Saved snapshot**: the configuration exactly as it was when this scan ran. Later edits to "
                "controls or policies do not change how this result is read.")
    snapshot = detail.get("snapshot") or {}
    st.dataframe(views.snapshot_overview(snapshot), hide_index=True,
                 column_config={"Value": st.column_config.TextColumn(width="large")})
    st.markdown("**Controls at scan time**, compared with their current settings")
    st.dataframe(views.snapshot_control_rows(snapshot, call(api.list_controls) or []), hide_index=True)
    with st.expander("Raw snapshot (JSON)"):
        st.json(snapshot, expanded=False)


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
    api = shared_client(api_base_url())
    page = render_sidebar(api)
    RENDERERS[page](api)


main()
