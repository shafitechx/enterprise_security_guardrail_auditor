"""Dashboard screens end to end (REQUIREMENTS §14.2): Streamlit's AppTest drives dashboard/app.py, which talks to a
real uvicorn server bound to 127.0.0.1 over HTTP, the dashboard's only channel to the backend.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from streamlit.testing.v1 import AppTest

from app.core.errors import ErrorCode

REPO_ROOT = Path(__file__).resolve().parents[2]
APP_FILE = str(REPO_ROOT / "dashboard" / "app.py")
FIXTURES = REPO_ROOT / "tests" / "fixtures"
TIMEOUT = 60
CODES = {c.value for c in ErrorCode}


@pytest.fixture
def api_url(app, monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        assert time.time() < deadline, "API server did not start"
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("API_BASE_URL", url)
    yield url
    server.should_exit = True
    thread.join(timeout=10)


def open_page(page: str, **state) -> AppTest:
    at = AppTest.from_file(APP_FILE, default_timeout=TIMEOUT)
    for key, value in state.items():
        at.session_state[key] = value
    at.session_state["page"] = page
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def scan(client, fixture: str, policy_key: str = "AWS-PRODUCTION", filename: str | None = None) -> int:
    from tests.helpers import upload

    content = fixture.encode() if filename else (FIXTURES / fixture).read_bytes()
    r = upload(client, content, policy_key, filename=filename or fixture)
    assert r.status_code == 201, r.text
    return r.json()["scan_id"]


def everything_shown(at: AppTest) -> str:
    """All text the page renders: markdown, captions, alerts, metrics, code, json and dataframe cells."""
    parts: list[str] = []
    for kind in ("markdown", "caption", "error", "info", "success", "warning", "subheader", "header", "code"):
        parts += [str(e.value) for e in getattr(at, kind)]
    parts += [f"{m.label} {m.value}" for m in at.metric]
    parts += [str(j.value) for j in at.json]
    parts += [df.value.to_csv() for df in at.dataframe]
    return "\n".join(parts)


def gauges(at: AppTest) -> list[dict]:
    figs = [json.loads(c.proto.spec) for c in at.get("plotly_chart")]
    return [f for f in figs if f["data"][0]["type"] == "indicator"]


# ----------------------------------------------------------------------------- binding and configuration

def test_dashboard_is_bound_to_loopback_and_reads_api_base_url():
    makefile = (REPO_ROOT / "Makefile").read_text()
    assert "DASH_HOST   ?= 127.0.0.1" in makefile and "--server.address $(DASH_HOST)" in makefile
    assert 'address = "127.0.0.1"' in (REPO_ROOT / ".streamlit" / "config.toml").read_text()
    assert 'os.environ.get("API_BASE_URL"' in (REPO_ROOT / "dashboard" / "api_client.py").read_text()


def test_every_screen_renders_and_uses_the_configured_api(api_url):
    for page in ("Dashboard", "Controls", "Policies", "New Scan", "Results", "History"):
        at = open_page(page)
        assert at.header[0].value == page
        assert api_url in at.sidebar.caption[0].value
        assert not at.error, (page, [e.value for e in at.error])


def test_api_unreachable_is_shown_with_code_and_message(monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    monkeypatch.setenv("API_BASE_URL", f"http://127.0.0.1:{dead}")
    at = open_page("Dashboard")
    assert at.error[0].value.startswith("**API_UNREACHABLE**: The API at http://127.0.0.1:")


# ----------------------------------------------------------------------------- Dashboard screen

def test_dashboard_shows_latest_scan_gauge_badge_counts_coverage_and_explanation(api_url, client):
    scan(client, "secure.tf")
    latest = scan(client, "insecure.tf")
    at = open_page("Dashboard")
    text = everything_shown(at)
    assert f"Latest scan #{latest}: insecure.tf" in text and "AWS-PRODUCTION" in text
    (gauge,) = gauges(at)
    assert gauge["data"][0]["value"] == 100 and gauge["data"][0]["gauge"]["axis"]["range"] == [0, 100]
    assert "Highest failed severity: CRITICAL" in text
    assert "Risk score 100" in text
    assert "Conclusive coverage 10 of 10" in text  # D120: the figure in the metric, its meaning in the caption
    assert "Applicable controls conclusively assessed (PASS or FAIL)." in [c.value for c in at.caption]
    assert "Skipped controls (inactive or archived): 0" in text
    bars = [json.loads(c.proto.spec) for c in at.get("plotly_chart")]
    assert any(f["data"][0]["type"] == "bar" and f["data"][0]["x"] == [10, 0, 0, 0] for f in bars)
    assert "Numerator 64 ÷ denominator 64" in text


def test_dashboard_shows_na_when_nothing_is_conclusive(api_url, client):
    scan(client, 'resource "aws_instance" "x" {\n  ami = "ami-123"\n}\n', "AWS-STORAGE", filename="empty.tf")
    at = open_page("Dashboard")
    (gauge,) = gauges(at)
    assert gauge["data"][0]["mode"] == "gauge"
    assert [a["text"] for a in gauge["layout"]["annotations"]] == ["N/A"]
    text = everything_shown(at)
    assert "Risk score N/A" in text and "No failed controls" in text and "denominator is 0" in text
    assert "Conclusive coverage N/A" in text  # risk.py: no applicable control → coverage N/A


def test_dashboard_without_scans_says_so(api_url):
    assert "No scans yet" in open_page("Dashboard").info[0].value


# ----------------------------------------------------------------------------- Results screen

def test_results_separate_aggregate_and_resource_level_with_reasons(api_url, client):
    scan_id = scan(client, "ambiguous.tf")
    at = open_page("Results", scan_id=scan_id)
    subheaders = [s.value for s in at.subheader]
    assert subheaders[:2] == ["Control outcomes (one row per control)", "Resource-level results"]
    aggregate, resources = at.dataframe[0].value, at.dataframe[1].value
    assert len(aggregate) == 10 and set(aggregate["Control"]) == {
        "TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD", "TF-GENERIC-SECRET", "TF-AWS-RDS-PUBLIC",
        "TF-AWS-EBS-ENCRYPT", "TF-AWS-S3-PUBLIC-BLOCK", "TF-AWS-S3-PUBLIC-ACL", "TF-AWS-S3-ENCRYPT-INTENT",
        "TF-AWS-CLOUDTRAIL"}
    inconclusive = aggregate[aggregate["Outcome"].str.contains("INCONCLUSIVE")]
    assert len(inconclusive) == 8
    assert all("could not be decided statically" in o for o in inconclusive["Outcome"])
    assert all(r.endswith("See resource-level reasons below.") for r in inconclusive["Reason"])
    assert len(resources) == 14
    rule = resources[resources["Resource"] == "aws_security_group_rule.ssh"]
    assert set(rule["Explanation / reason"]) == {"unsupported rule resource; not analysed"}
    assert "Findings (0)" in subheaders


def test_results_label_not_applicable_with_reason(api_url, client):
    scan_id = scan(client, 'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n', "AWS-STORAGE",
                   filename="ebs.tf")
    aggregate = open_page("Results", scan_id=scan_id).dataframe[0].value
    na = aggregate[aggregate["Control"] == "TF-AWS-S3-PUBLIC-BLOCK"].iloc[0]
    assert na["Outcome"] == "– NOT APPLICABLE: no in-scope resources"
    assert na["Reason"] == ("No in-scope resource (aws_s3_bucket, aws_s3_bucket_public_access_block) in the file; "
                            "excluded from the score.")


def test_results_show_findings_with_remediation_and_only_redacted_evidence(api_url, client):
    scan_id = scan(client, "insecure.tf")
    at = open_page("Results", scan_id=scan_id)
    text = everything_shown(at)
    assert "Findings (14)" in text
    assert "**Remediation:** Restrict SSH ingress to known administrative CIDRs" in text
    assert "AKIA****************" in text
    for secret in ("AKIAIOSFODNN7EXAMPLE", "hunter2-fake-insecure"):
        assert secret not in text
    source = (FIXTURES / "insecure.tf").read_text()
    for line in (ln.strip() for ln in source.splitlines()):
        if "=" in line and ("password" in line or "AKIA" in line):
            assert line not in text


def test_results_show_skipped_controls_with_reason(api_url, client):
    from tests.helpers import control_id

    client.post(f"/api/controls/{control_id(client, 'TF-AWS-CLOUDTRAIL')}/archive")
    scan_id = scan(client, "secure.tf")
    at = open_page("Results", scan_id=scan_id)
    skipped = at.dataframe[1].value
    assert list(skipped["Control"]) == ["TF-AWS-CLOUDTRAIL"] and list(skipped["Reason"]) == ["skipped (archived)"]
    assert "Skipped controls (inactive or archived): 1" in everything_shown(at)


def test_results_for_failed_scan_show_error_code(api_url, client):
    from tests.helpers import upload

    r = upload(client, b'resource "aws_s3_bucket" "x" {', "AWS-PRODUCTION", filename="broken.tf")
    at = open_page("Results", scan_id=r.json()["error"]["scan_id"])
    assert at.error[0].value.startswith("**PARSE_ERROR**:")


# ----------------------------------------------------------------------------- New Scan screen

def test_new_scan_uploads_through_the_api_and_shows_the_risk_panel(api_url, client):
    at = open_page("New Scan")
    assert all(o.startswith("AWS-") for o in at.selectbox(key="scan-policy").options)
    at.get("file_uploader")[0].upload("insecure.tf", (FIXTURES / "insecure.tf").read_bytes()).run()
    at.button(key="scan-run").click().run()
    assert not at.exception
    assert at.success[0].value.endswith("completed.")
    assert gauges(at)[0]["data"][0]["value"] == 100
    assert len(client.get("/api/scans").json()) == 1


def test_new_scan_shows_api_error_code_and_message(api_url, client):
    at = open_page("New Scan")
    at.get("file_uploader")[0].upload("empty.tf", b"").run()
    at.button(key="scan-run").click().run()
    assert at.error[0].value == "**EMPTY_FILE**: " + client.post(
        "/api/scans", files={"file": ("e.tf", b"")},
        data={"policy_id": str(client.get("/api/policies").json()[0]["id"])}).json()["error"]["message"]


def test_new_scan_lists_only_active_policies(api_url, client):
    from tests.helpers import policy_id

    client.put(f"/api/policies/{policy_id(client, 'AWS-BASELINE')}", json={"status": "INACTIVE"})
    options = open_page("New Scan").selectbox(key="scan-policy").options
    assert not any(o.startswith("AWS-BASELINE") for o in options) and len(options) == 2


# ----------------------------------------------------------------------------- Controls and Policies screens

def test_controls_filter_and_invalid_parameters_show_api_error(api_url):
    at = open_page("Controls")
    assert len(at.dataframe[0].value) == 10
    at.text_input(key="flt-name").set_value("SSH").run()
    assert list(at.dataframe[0].value["Key"]) == ["TF-AWS-SG-SSH-OPEN"]
    at.text_area[-1].set_value('{"port": "not-a-port"}')
    at.get("form_submit_button")[0].click().run()
    assert at.error, "no error shown"
    code = at.error[0].value.split("**")[1]
    assert code in CODES and code == "INVALID_PARAMETERS"


def test_controls_local_json_error_is_shown_without_calling_the_api(api_url):
    at = open_page("Controls")
    at.text_area[-1].set_value("{not json")
    at.get("form_submit_button")[0].click().run()
    assert at.error[0].value.startswith("Parameters are not valid JSON")


def test_controls_edit_and_archive_go_through_the_api(api_url, client):
    at = open_page("Controls")
    at.text_input(key="flt-name").set_value("CloudTrail").run()
    at.number_input[0].set_value(3.0)
    at.get("form_submit_button")[0].click().run()
    assert at.success[0].value == "Saved TF-AWS-CLOUDTRAIL."
    at.button(key=[b.key for b in at.button if b.key and b.key.startswith("archive-")][0]).click().run()
    at.button(key=[b.key for b in at.button if b.key and b.key.startswith("archive-confirm-")][0]).click().run()
    assert "archived" in at.success[0].value
    ctl = [c for c in client.get("/api/controls").json() if c["control_key"] == "TF-AWS-CLOUDTRAIL"][0]
    assert (ctl["risk_weight"], ctl["status"]) == (3.0, "ARCHIVED")


def test_policies_create_shows_api_error_for_empty_policy(api_url):
    at = open_page("Policies")
    assert len(at.dataframe[0].value) == 3
    create_form = [f for f in at.get("form_submit_button") if f.label == "Create policy"][0]
    key_input = [t for t in at.text_input if t.label == "Policy key" and not t.disabled][0]
    key_input.set_value("NEW-ONE")
    [t for t in at.text_input if t.label == "Name"][-1].set_value("New one")
    create_form.click().run()
    assert at.error[0].value.startswith("**POLICY_EMPTY**:")


# ----------------------------------------------------------------------------- History screen

def test_history_lists_scans_and_shows_saved_snapshot(api_url, client):
    scan(client, "secure.tf")
    newest = scan(client, "insecure.tf")
    at = open_page("History")
    table = at.dataframe[0].value
    assert list(table["Scan"]) == [newest, newest - 1] and list(table["Risk score"]) == ["100", "0"]
    snapshot = at.json[0].value
    snapshot = json.loads(snapshot) if isinstance(snapshot, str) else snapshot
    assert snapshot["schema_version"] == "1" and snapshot["source"]["filename"] == "insecure.tf"
    assert "hunter2-fake-insecure" not in everything_shown(at)


# ----------------------------------------------------------------------------- §9: INCONCLUSIVE is never "clean" (D113)

def _alerts(at: AppTest, kind: str) -> list[str]:
    return [str(e.value) for e in getattr(at, kind)]


def test_dashboard_marks_an_inconclusive_scan_as_incomplete_not_clean(api_url, client):
    scan(client, "ambiguous.tf")  # 2 PASS, 8 INCONCLUSIVE, 0 FAIL under AWS-PRODUCTION (expected_results.json)
    at = open_page("Dashboard")
    assert _alerts(at, "success") == []
    assert any(w.startswith("**Incomplete assessment: this is not a clean result.**") and "8 of 10" in w
               for w in _alerts(at, "warning"))
    text = everything_shown(at)
    assert "No failed controls · assessment incomplete" in text
    (gauge,) = gauges(at)
    assert gauge["data"][0]["title"]["text"] == "Risk score (partial: 2 of 10 controls conclusive)"


def test_results_for_an_inconclusive_scan_do_not_say_clean(api_url, client):
    scan_id = scan(client, "ambiguous.tf")
    at = open_page("Results", scan_id=scan_id)
    assert _alerts(at, "success") == []
    assert ("No findings, because no control failed. 8 control(s) are INCONCLUSIVE, so this is not a clean result."
            in _alerts(at, "warning"))


def test_clean_and_failing_scans_get_their_own_verdicts(api_url, client):
    secure = scan(client, "secure.tf")
    at = open_page("Results", scan_id=secure)
    assert any(s.startswith("**All 10 applicable control(s) passed.**") for s in _alerts(at, "success"))
    assert "No findings: no control failed." in _alerts(at, "success")
    insecure = scan(client, "insecure.tf")
    at = open_page("Results", scan_id=insecure)
    assert any(e.startswith("**10 control(s) failed.**") for e in _alerts(at, "error"))
    assert _alerts(at, "success") == []


def test_history_shows_a_verdict_per_scan(api_url, client):
    for fixture in ("secure.tf", "ambiguous.tf", "insecure.tf"):
        scan(client, fixture)
    table = open_page("History").dataframe[0].value
    assert list(table["Assessment"]) == ["Findings (10 failed)", "Incomplete (8 inconclusive)",
                                         "Clean (all applicable passed)"]


# ----------------------------------------------------------------------------- application shell (PI-2, D114)

def test_sidebar_has_workflow_navigation_api_status_and_glossary(api_url):
    from dashboard import ui

    at = open_page("Dashboard")
    nav = at.sidebar.radio(key="page")
    assert tuple(nav.options) == tuple(ui.nav_label(p) for p in ui.PAGES) and nav.label == "Navigate"
    assert nav.value == "Dashboard"  # the session value stays the plain page name
    sidebar_md = [str(m.value) for m in at.sidebar.markdown]
    assert any("GuardRail" in m for m in sidebar_md)
    assert any("API connected · v0.1.0" in m for m in sidebar_md)
    assert "What do the outcomes mean?" in [e.label for e in at.sidebar.expander]


def test_every_screen_has_a_purpose_line_and_how_it_works(api_url):
    from dashboard import ui

    for page in ui.PAGES:
        at = open_page(page)
        main_captions = [c.value for c in at.main.caption]
        assert main_captions[0] == ui.PAGE_INFO[page][0], page
        assert "How this page works" in [e.label for e in at.main.expander], page
        assert "§" not in everything_shown(at), page


def test_sidebar_reports_an_unreachable_api_without_failing_the_page(monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    monkeypatch.setenv("API_BASE_URL", f"http://127.0.0.1:{dead}")
    at = open_page("Controls")
    assert any("API unreachable" in str(m.value) for m in at.sidebar.markdown)
    assert at.error[0].value.startswith("**API_UNREACHABLE**:")


def test_open_full_results_still_navigates_through_the_page_key(api_url, client):
    scan_id = scan(client, "insecure.tf")
    at = open_page("Dashboard")
    at.button(key="open-latest").click().run()
    assert at.session_state["page"] == "Results" and at.session_state["scan_id"] == scan_id
    assert at.header[0].value == "Results"


# ----------------------------------------------------------------------------- New Scan and Results (PI-3, D115)

def test_new_scan_previews_the_policy_and_states_the_upload_rules(api_url):
    at = open_page("New Scan")
    assert [s.value for s in at.subheader] == ["1. Choose a policy", "2. Upload a Terraform file",
                                               "3. Run the assessment"]
    text = everything_shown(at)
    assert "**10 ACTIVE control(s)** will be evaluated (total weight 64)." in text
    assert "up to 1 MiB" in text and "never executed" in text
    preview = at.dataframe[0].value
    assert len(preview) == 10 and list(preview["Severity"])[:4] == ["CRITICAL"] * 4


def test_new_scan_result_stays_on_the_page_after_another_interaction(api_url, client):
    at = open_page("New Scan")
    at.get("file_uploader")[0].upload("insecure.tf", (FIXTURES / "insecure.tf").read_bytes()).run()
    at.button(key="scan-run").click().run()
    scan_id = client.get("/api/scans").json()[0]["scan_id"]
    at.selectbox(key="scan-policy").select_index(1).run()  # any other interaction reruns the script
    assert not at.exception
    assert at.success[0].value == f"Scan #{scan_id} completed."
    assert gauges(at)[0]["data"][0]["value"] == 100
    assert len(client.get("/api/scans").json()) == 1  # the rerun did not scan again


def test_new_scan_blocks_a_policy_without_active_controls(api_url, client):
    from tests.helpers import control_id

    rds = control_id(client, "TF-AWS-RDS-PUBLIC")
    r = client.post("/api/policies", json={"policy_key": "ONLY-RDS", "name": "Only RDS", "control_ids": [rds]})
    assert r.status_code == 201
    client.put(f"/api/controls/{rds}", json={"status": "INACTIVE"})
    at = open_page("New Scan")
    label = [o for o in at.selectbox(key="scan-policy").options if o.startswith("ONLY-RDS")][0]
    at.selectbox(key="scan-policy").set_value(label).run()
    assert any("cannot be used for a scan" in w.value for w in at.warning)
    at.get("file_uploader")[0].upload("secure.tf", (FIXTURES / "secure.tf").read_bytes()).run()
    assert at.button(key="scan-run").disabled


def test_results_are_organised_in_tabs_with_findings_shown_once(api_url, client):
    scan_id = scan(client, "insecure.tf")
    at = open_page("Results", scan_id=scan_id)
    assert [t.label for t in at.tabs] == ["Control outcomes (10)", "Resource results (16)", "Findings (14)",
                                          "How the score is calculated"]
    columns = [set(df.value.columns) for df in at.dataframe]
    assert not any({"Title", "Remediation"} <= c for c in columns)  # no second findings table
    labels = [e.label for e in at.expander if " · " in e.label]
    assert len(labels) == 14 and labels[0].startswith("CRITICAL") and labels[-1].startswith("MEDIUM")
    secrets = [lbl for lbl in labels if "TF-GENERIC-SECRET" in lbl]
    assert secrets == ["CRITICAL · TF-GENERIC-SECRET · insecure.tf:4", "CRITICAL · TF-GENERIC-SECRET · insecure.tf:37"]
    text = everything_shown(at)
    assert "- **Source CIDR**: `0.0.0.0/0`" in text and "- **Masked value**: `AKIA****************`" in text
    assert "AKIAIOSFODNN7EXAMPLE" not in text and "hunter2-fake-insecure" not in text


def test_results_filters_narrow_resources_and_findings(api_url, client):
    scan_id = scan(client, "insecure.tf")
    at = open_page("Results", scan_id=scan_id)
    at.multiselect(key=f"res-outcome-{scan_id}").set_value(["PASS"]).run()
    resources = at.dataframe[1].value
    assert len(resources) == 2 and set(resources["Outcome"]) == {"✔ PASS"}
    assert "Showing 2 of 16 results." in [c.value for c in at.caption]
    at.text_input(key=f"res-query-{scan_id}").input("no-such-resource").run()
    assert len(at.dataframe[1].value) == 0
    at.multiselect(key=f"fnd-sev-{scan_id}").set_value(["MEDIUM"]).run()
    labels = [e.label for e in at.expander if " · " in e.label]
    assert labels == ["MEDIUM · TF-AWS-CLOUDTRAIL · aws_cloudtrail.trail",
                      "MEDIUM · TF-AWS-S3-ENCRYPT-INTENT · aws_s3_bucket.public"]
    assert "Showing 2 of 14 findings." in [c.value for c in at.caption]


def test_results_score_tab_breaks_the_score_down_by_control(api_url, client):
    scan_id = scan(client, "ambiguous.tf")
    at = open_page("Results", scan_id=scan_id)
    breakdown = [df.value for df in at.dataframe if "Counts toward" in df.value.columns][0]
    assert len(breakdown) == 10
    assert list(breakdown["Counts toward"]).count("Excluded: could not be decided") == 8
    assert sum(breakdown[breakdown["Counts toward"] != "Excluded: could not be decided"]["Weight used"]) == 15
    assert "Denominator (weight of PASS and FAIL controls) = **15**" in everything_shown(at)


# ----------------------------------------------------------------------------- Controls and Policies (PI-4, D116)

def _control(client, key: str) -> dict:
    return [c for c in client.get("/api/controls").json() if c["control_key"] == key][0]


def _policy(client, key: str) -> dict:
    return [p for p in client.get("/api/policies").json() if p["policy_key"] == key][0]


def test_control_edit_form_offers_only_active_and_inactive(api_url):
    at = open_page("Controls")
    filter_status = at.selectbox(key="flt-status")
    form_status = [sb for sb in at.selectbox if sb.label == "Status" and sb.key != "flt-status"]
    assert "ARCHIVED" in filter_status.options  # filtering by ARCHIVED is still possible
    assert [list(sb.options) for sb in form_status] == [["ACTIVE", "INACTIVE"]]


def test_archive_needs_confirmation_and_can_be_cancelled(api_url, client):
    at = open_page("Controls")
    at.text_input(key="flt-name").set_value("CloudTrail").run()
    cid = _control(client, "TF-AWS-CLOUDTRAIL")["id"]
    at.button(key=f"archive-{cid}").click().run()
    assert any("permanent" in w.value for w in at.warning)
    assert _control(client, "TF-AWS-CLOUDTRAIL")["status"] == "ACTIVE"  # nothing happened yet
    at.button(key=f"archive-cancel-{cid}").click().run()
    assert not any("permanent" in w.value for w in at.warning)
    assert _control(client, "TF-AWS-CLOUDTRAIL")["status"] == "ACTIVE"
    at.button(key=f"archive-{cid}").click().run()
    at.button(key=f"archive-confirm-{cid}").click().run()
    assert _control(client, "TF-AWS-CLOUDTRAIL")["status"] == "ARCHIVED"
    assert at.success[0].value.startswith("TF-AWS-CLOUDTRAIL archived.")


def test_archived_control_is_read_only(api_url, client):
    client.post(f"/api/controls/{_control(client, 'TF-AWS-CLOUDTRAIL')['id']}/archive")
    at = open_page("Controls")
    at.selectbox(key="flt-status").set_value("ARCHIVED").run()
    assert list(at.dataframe[0].value["Key"]) == ["TF-AWS-CLOUDTRAIL"]
    assert any("cannot be edited or re-activated" in i.value for i in at.info)
    assert not at.get("form_submit_button")
    assert not [b for b in at.button if b.key and b.key.startswith("archive-")]


def test_saved_control_changes_show_immediately(api_url, client):
    at = open_page("Controls")
    at.text_input(key="flt-name").set_value("CloudTrail").run()
    at.number_input[0].set_value(4.5)
    at.get("form_submit_button")[0].click().run()
    assert at.success[0].value == "Saved TF-AWS-CLOUDTRAIL."
    assert list(at.dataframe[0].value["Weight"]) == [4.5]  # the list was refreshed, not stale
    assert at.number_input[0].value == 4.5


def test_policy_picker_hides_archived_controls_except_existing_ones(api_url, client):
    client.post(f"/api/controls/{_control(client, 'TF-AWS-CLOUDTRAIL')['id']}/archive")
    at = open_page("Policies")
    edit_options, create_options = (list(m.options) for m in at.multiselect)
    assert "TF-AWS-CLOUDTRAIL · MEDIUM (ARCHIVED)" in edit_options  # AWS-PRODUCTION already contains it
    assert not any(o.startswith("TF-AWS-CLOUDTRAIL") for o in create_options)
    assert len(create_options) == 9


def test_policy_key_is_checked_locally_before_calling_the_api(api_url, client):
    at = open_page("Policies")
    [t for t in at.text_input if t.label == "Policy key" and not t.disabled][0].set_value("lower-case")
    [t for t in at.text_input if t.label == "Name"][-1].set_value("Lower")
    [f for f in at.get("form_submit_button") if f.label == "Create policy"][0].click().run()
    assert at.error[0].value.startswith("Policy key must be 3–64 characters")
    assert len(client.get("/api/policies").json()) == 3


def test_archiving_a_policy_requires_the_confirmation_box(api_url, client):
    at = open_page("Policies")
    status = [s for s in at.selectbox if s.label == "Status"][0]
    status.set_value("ARCHIVED")
    [f for f in at.get("form_submit_button") if f.label == "Save policy"][0].click().run()
    assert at.error[0].value.startswith("To archive this policy, tick the confirmation box.")
    assert _policy(client, "AWS-PRODUCTION")["status"] == "ACTIVE"
    [s for s in at.selectbox if s.label == "Status"][0].set_value("ARCHIVED")
    at.checkbox[0].check()
    [f for f in at.get("form_submit_button") if f.label == "Save policy"][0].click().run()
    assert _policy(client, "AWS-PRODUCTION")["status"] == "ARCHIVED"
    assert at.success[0].value == "Saved AWS-PRODUCTION."


def test_policies_table_and_editor_say_whether_a_policy_can_scan(api_url, client):
    rds = _control(client, "TF-AWS-RDS-PUBLIC")["id"]
    client.post("/api/policies", json={"policy_key": "ONLY-RDS", "name": "Only RDS", "control_ids": [rds]})
    client.put(f"/api/controls/{rds}", json={"status": "INACTIVE"})
    at = open_page("Policies")
    table = at.dataframe[0].value
    assert dict(zip(table["Key"], table["Ready to scan"])) == {
        "AWS-PRODUCTION": "Yes", "AWS-BASELINE": "Yes", "AWS-STORAGE": "Yes", "ONLY-RDS": "No"}
    pick = at.selectbox(key="pol-pick")
    pick.set_value(_policy(client, "ONLY-RDS")["id"]).run()
    assert any("no ACTIVE control" in w.value for w in at.warning)


# ----------------------------------------------------------------------------- Dashboard and History (PI-5, D117)

def _broken(client) -> int:
    from tests.helpers import upload

    return upload(client, b'resource "aws_s3_bucket" "x" {', "AWS-PRODUCTION", filename="broken.tf").json()[
        "error"]["scan_id"]


def test_dashboard_without_scans_shows_configuration_and_getting_started(api_url):
    at = open_page("Dashboard")
    text = everything_shown(at)
    assert "ACTIVE controls" in text and "10 of 10" in text and "Policies ready to scan" in text and "3 of 3" in text
    assert "Getting started" in [s.value for s in at.subheader]
    at.button(key="start-scan").click().run()
    assert at.session_state["page"] == "New Scan" and at.header[0].value == "New Scan"


def test_dashboard_reports_a_newer_failed_scan_and_shows_the_latest_completed_one(api_url, client):
    completed = scan(client, "insecure.tf")
    failed = _broken(client)
    at = open_page("Dashboard")
    assert any(w.value.startswith(f"The most recent scan #{failed} (`broken.tf`) failed with **PARSE_ERROR**")
               for w in at.warning)
    assert f"Latest completed scan #{completed}: insecure.tf" in [s.value for s in at.subheader]
    assert gauges(at)[0]["data"][0]["value"] == 100
    text = everything_shown(at)
    assert "Findings in latest scan" in text and ">14<" in text
    at.button(key="open-latest").click().run()
    assert at.session_state["scan_id"] == completed


def test_dashboard_with_only_failed_scans_does_not_break(api_url, client):
    failed = _broken(client)
    at = open_page("Dashboard")
    assert any(f"#{failed}" in w.value for w in at.warning)
    assert gauges(at) == [] and not at.exception
    assert list(at.dataframe[0].value["Assessment"]) == ["Scan failed"]


def test_dashboard_lists_recent_scans_and_links_to_history(api_url, client):
    ids = [scan(client, "secure.tf") for _ in range(6)]
    at = open_page("Dashboard")
    recent = at.dataframe[-1].value
    assert list(recent["Scan"]) == ids[::-1][:5]
    assert "Showing the 5 most recent of 6 scans." in [c.value for c in at.caption]
    at.button(key="open-history").click().run()
    assert at.header[0].value == "History"


def test_history_filters_by_status_policy_and_file_name(api_url, client):
    scan(client, "secure.tf")
    scan(client, "insecure.tf", "AWS-STORAGE")
    failed = _broken(client)
    at = open_page("History")
    assert len(at.dataframe[0].value) == 3
    at.selectbox(key="hist-status").set_value("FAILED").run()
    assert list(at.dataframe[0].value["Scan"]) == [failed]
    at.selectbox(key="hist-status").set_value("").run()
    at.selectbox(key="hist-policy").set_value("AWS-STORAGE").run()
    assert list(at.dataframe[0].value["File"]) == ["insecure.tf"]
    at.selectbox(key="hist-policy").set_value("").run()
    at.text_input(key="hist-query").input("BROKEN").run()  # case-insensitive substring of the file name
    assert list(at.dataframe[0].value["File"]) == ["broken.tf"]
    assert "Showing 1 of 3 scans, newest first." in [c.value for c in at.caption]


def test_history_snapshot_shows_weights_at_scan_time_next_to_current_ones(api_url, client):
    from tests.helpers import control_id

    scan_id = scan(client, "insecure.tf")
    client.put(f"/api/controls/{control_id(client, 'TF-AWS-SG-SSH-OPEN')}", json={"risk_weight": 7.0})
    at = open_page("History", scan_id=scan_id)
    overview = [df.value for df in at.dataframe if list(df.value.columns) == ["Item", "Value"]][0]
    items = dict(zip(overview["Item"], overview["Value"]))
    assert items["File"] == "insecure.tf" and len(items["SHA-256"]) == 64
    controls = [df.value for df in at.dataframe if "Changed since this scan" in df.value.columns][0]
    ssh = controls[controls["Control"] == "TF-AWS-SG-SSH-OPEN"].iloc[0]
    assert (ssh["Weight used"], ssh["Weight now"], ssh["Changed since this scan"]) == ("10", "7", "Yes")
    assert list(controls["Changed since this scan"]).count("Yes") == 1
    assert "hunter2-fake-insecure" not in everything_shown(at) and "AKIAIOSFODNN7EXAMPLE" not in everything_shown(at)


def test_history_detail_of_a_failed_scan_explains_it(api_url, client):
    failed = _broken(client)
    at = open_page("History", scan_id=failed)
    assert any(w.value.startswith("This scan failed with **PARSE_ERROR**") for w in at.warning)
    assert not [b for b in at.button if b.key == "history-open"]


# ----------------------------------------------------------------------------- create a control (PI-7, D119)

@pytest.mark.parametrize("evaluator", ["attribute_match", "network_exposure", "iam_wildcard", "secret_pattern",
                                       "related_resource"])
def test_every_create_template_is_accepted_by_the_api(client, evaluator):
    from dashboard import ui

    types, params = ui.CONTROL_TEMPLATES[evaluator]
    r = client.post("/api/controls", json={
        "control_key": f"TPL-{evaluator.upper().replace('_', '-')}", "name": "n", "description": "d",
        "resource_types": types, "evaluator_type": evaluator, "parameters_json": params, "severity": "LOW",
        "remediation": "r"})
    assert r.status_code == 201, r.text


def _open_create(at: AppTest) -> AppTest:
    at.button(key="ctl-new").click().run()
    assert "New control" in [s.value for s in at.subheader]
    return at


def test_create_control_through_the_dashboard(api_url, client):
    at = _open_create(open_page("Controls"))
    at.text_input(key="new-key").input("TF-AWS-RDS-ENCRYPT")
    at.text_input(key="new-name").input("RDS storage not encrypted")
    at.text_area(key="new-desc").input("RDS instance without storage encryption declared.")
    at.text_area(key="new-rem").input("Set storage_encrypted = true.")
    at.selectbox(key="new-sev").set_value("HIGH")
    [f for f in at.get("form_submit_button") if f.label == "Create control"][0].click().run()
    assert not at.exception
    assert at.success[0].value == "Created TF-AWS-RDS-ENCRYPT (weight 5)."  # HIGH default weight
    created = _control(client, "TF-AWS-RDS-ENCRYPT")
    assert (created["evaluator_type"], created["resource_types"], created["status"]) == (
        "attribute_match", ["aws_db_instance"], "ACTIVE")
    assert "TF-AWS-RDS-ENCRYPT" in list(at.dataframe[0].value["Key"])  # back on the refreshed list


def test_create_control_template_follows_the_evaluator(api_url):
    at = _open_create(open_page("Controls"))
    at.selectbox(key="new-evaluator").set_value("secret_pattern").run()
    assert at.text_input(key="new-types-secret_pattern").value == "*"
    assert json.loads(at.text_area(key="new-params-secret_pattern").value) == {
        "pattern_sets": ["aws_access_key", "private_key_block"]}


def test_create_control_shows_local_and_api_errors_and_creates_nothing(api_url, client):
    at = _open_create(open_page("Controls"))
    at.text_input(key="new-key").input("bad key")
    [f for f in at.get("form_submit_button") if f.label == "Create control"][0].click().run()
    assert at.error[0].value.startswith("Control key must be 3–64 characters")
    at.selectbox(key="new-evaluator").set_value("network_exposure").run()  # outside the form: pick it first
    at.text_input(key="new-key").input("TF-AWS-BAD-PORT")
    at.text_input(key="new-name").input("Bad")
    at.text_area(key="new-desc").input("Bad")
    at.text_area(key="new-rem").input("Bad")
    at.text_area(key="new-params-network_exposure").input('{"port": "not-a-port", "protocols": ["tcp"]}')
    [f for f in at.get("form_submit_button") if f.label == "Create control"][0].click().run()
    assert at.error[0].value.startswith("**INVALID_PARAMETERS**:")
    assert len(client.get("/api/controls").json()) == 10


def test_create_control_can_be_cancelled(api_url):
    at = _open_create(open_page("Controls"))
    at.button(key="ctl-new-cancel").click().run()
    assert "New control" not in [s.value for s in at.subheader] and len(at.dataframe[0].value) == 10


# ----------------------------------------------------------------------------- display fixes (D120)

def test_coverage_metric_value_is_short_enough_not_to_be_cut_off(api_url, client):
    sid = scan(client, "ambiguous.tf")
    at = open_page("Results", scan_id=sid)
    (metric,) = [m for m in at.metric if m.label == "Conclusive coverage"]
    assert metric.value == "2 of 10"
    assert "Applicable controls conclusively assessed (PASS or FAIL)." in [c.value for c in at.caption]


def test_upload_box_uses_the_api_upload_limit_not_streamlits_200mb_default(api_url):
    at = open_page("New Scan")
    (uploader,) = at.get("file_uploader")
    assert uploader.proto.max_upload_size_mb == 1  # API default MAX_UPLOAD_BYTES = 1 MiB
