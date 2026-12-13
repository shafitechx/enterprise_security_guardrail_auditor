"""Dashboard presentation helpers and API client (REQUIREMENTS §14.2, §10, §7.2). No Streamlit, no server."""
from __future__ import annotations

import httpx
import pytest

from dashboard import views
from dashboard.api_client import DEFAULT_API_BASE_URL, UNEXPECTED, UNREACHABLE, ApiClient, ApiError, api_base_url

# ----------------------------------------------------------------------------- evidence allow-list

def test_safe_evidence_keeps_only_allow_listed_scalar_keys():
    ev = {"ingress_index": 0, "from_port": 22, "cidr": "0.0.0.0/0", "raw_block": "password = \"x\"",
          "source_text": "secret", "nested": {"a": 1}, "protocol": ["tcp"]}
    assert views.safe_evidence(ev) == {"ingress_index": 0, "from_port": 22, "cidr": "0.0.0.0/0"}


def test_safe_evidence_filters_declaration_items_and_truncates_long_values():
    ev = {"anchor": "aws_s3_bucket.a", "declarations": [
        {"source": "companion", "kind": "x", "attribute": "acl", "outcome": "FAIL", "observed_value": "v" * 500,
         "raw_block": "leak"}, "not-a-dict"]}
    out = views.safe_evidence(ev)
    assert set(out["declarations"][0]) == views.DECLARATION_KEYS
    assert len(out["declarations"][0]["observed_value"]) == views.MAX_VALUE_CHARS + 1
    assert len(out["declarations"]) == 1


@pytest.mark.parametrize("value", [None, "text", [1], 3])
def test_safe_evidence_of_non_dict_is_empty(value):
    assert views.safe_evidence(value) == {} and views.evidence_text(value) == ""


def test_masked_secret_evidence_is_shown_masked_only():
    ev = {"pattern_set": "aws_access_key", "line": 4, "masked_value": "AKIA****************"}
    assert views.evidence_text(ev) == '{"line": 4, "masked_value": "AKIA****************", "pattern_set": "aws_access_key"}'


# ----------------------------------------------------------------------------- score, gauge, chart

SCORED = {"risk_score": 37.5, "risk_score_display": 38, "numerator": 15.0, "denominator": 40.0,
          "excluded_controls": 2, "highest_failed_severity": "HIGH",
          "outcome_counts": {"PASS": 3, "FAIL": 2, "INCONCLUSIVE": 1, "NOT_APPLICABLE": 1}}
NA = {"risk_score": None, "risk_score_display": None, "numerator": 0.0, "denominator": 0.0,
      "excluded_controls": 4, "highest_failed_severity": "None", "outcome_counts": {"NOT_APPLICABLE": 4}}


def test_score_text_is_display_value_or_na():
    assert views.score_text(SCORED) == "38" and views.score_text(NA) == "N/A"


def test_score_explanation_gives_formula_numerator_denominator_and_exclusions():
    text = views.score_explanation(SCORED)
    for part in ("100 × Σ weight of FAIL controls", "Numerator 15", "denominator 40", "37.50", "displayed as 38",
                 "2 control(s) are excluded", "INCONCLUSIVE or NOT_APPLICABLE"):
        assert part in text


def test_score_explanation_for_zero_denominator_says_na_not_zero():
    text = views.score_explanation(NA)
    assert "denominator is 0" in text and "N/A" in text


def test_risk_gauge_is_a_0_to_100_plotly_gauge_coloured_by_highest_failed_severity():
    ind = views.risk_gauge(SCORED).data[0]
    assert ind.type == "indicator" and ind.mode == "gauge+number" and ind.value == 37.5
    assert tuple(ind.gauge.axis.range) == (0, 100)
    assert ind.gauge.bar.color == views.SEVERITY_COLORS["HIGH"]


def test_risk_gauge_shows_na_without_a_number():
    fig = views.risk_gauge(NA)
    ind = fig.data[0]
    assert ind.mode == "gauge" and ind.value == 0
    assert [a.text for a in fig.layout.annotations] == ["N/A"]


def test_outcome_chart_has_one_labelled_bar_per_outcome_in_fixed_order():
    bar = views.outcome_chart(SCORED["outcome_counts"]).data[0]
    assert list(bar.x) == [2, 1, 3, 1]
    assert [y.split(" ", 1)[1].split(":")[0] for y in bar.y] == ["FAIL", "INCONCLUSIVE", "PASS", "NOT APPLICABLE"]
    assert list(bar.text) == ["2", "1", "3", "1"]  # plotly stores text labels as strings
    assert list(bar.marker.color) == [views.OUTCOME_COLORS[o] for o in views.OUTCOME_ORDER]


@pytest.mark.parametrize(("severity", "label"), [("CRITICAL", "Highest failed severity: CRITICAL"),
                                                 ("None", "No failed controls"), (None, "No failed controls")])
def test_severity_badge(severity, label):
    assert label in views.severity_badge_html(severity)


# ----------------------------------------------------------------------------- tables and labels

def test_outcome_labels_explain_inconclusive_and_not_applicable():
    assert "could not be decided statically" in views.outcome_label("INCONCLUSIVE")
    assert "no in-scope resources" in views.outcome_label("NOT_APPLICABLE")


def test_aggregate_rows_give_reasons_for_inconclusive_and_not_applicable():
    aggregates = [
        {"control_key": "A", "outcome": "NOT_APPLICABLE", "result_counts": {}, "severity": "HIGH", "weight_used": 5},
        {"control_key": "B", "outcome": "INCONCLUSIVE", "result_counts": {"INCONCLUSIVE": 2, "PASS": 1}},
        {"control_key": "C", "outcome": "FAIL", "result_counts": {"FAIL": 1}},
    ]
    snapshot = {"controls": [{"control_key": "A", "resource_types": ["aws_ebs_volume"]}]}
    rows = views.aggregate_rows(aggregates, snapshot)
    assert rows[0]["Reason"] == "No in-scope resource (aws_ebs_volume) in the file; excluded from the score."
    assert rows[1]["Reason"].startswith("2 resource(s) could not be decided statically")
    assert rows[2]["Reason"] == "" and rows[2]["FAIL"] == 1


def test_result_rows_sort_fail_first_and_carry_reason_and_redacted_evidence():
    results = [
        {"control_key": "X", "resource_address": "b", "outcome": "PASS", "explanation": "ok", "evidence": {}},
        {"control_key": "X", "resource_address": "a", "outcome": "INCONCLUSIVE", "explanation": "dynamic ingress",
         "evidence": {"raw_block": "leak"}, "source_location": "7"},
        {"control_key": "X", "resource_address": "c", "outcome": "FAIL", "explanation": "open",
         "evidence": {"cidr": "0.0.0.0/0"}},
    ]
    rows = views.result_rows(results)
    assert [r["Resource"] for r in rows] == ["c", "a", "b"]
    assert rows[1]["Explanation / reason"] == "dynamic ingress" and rows[1]["Evidence (redacted)"] == ""
    assert rows[1]["Line"] == "7" and rows[0]["Evidence (redacted)"] == '{"cidr": "0.0.0.0/0"}'


def test_finding_rows_include_remediation():
    f = {"severity": "HIGH", "control_key": "K", "resource_address": "r", "title": "t", "remediation": "fix it",
         "evidence": {"attribute": "encrypted", "observed_value": None}}
    assert views.finding_rows([f])[0]["Remediation"] == "fix it"


@pytest.mark.parametrize(("text", "ok"), [('{"port": 22}', True), ("[1]", False), ("{bad", False)])
def test_parse_parameters(text, ok):
    value, problem = views.parse_parameters(text)
    assert (value is not None, problem is None) == (ok, ok)


# ----------------------------------------------------------------------------- API client

def _client(handler) -> ApiClient:
    return ApiClient("http://127.0.0.1:9", http=httpx.Client(base_url="http://127.0.0.1:9",
                                                             transport=httpx.MockTransport(handler)))


def test_api_base_url_comes_from_environment(monkeypatch):
    monkeypatch.setenv("API_BASE_URL", "http://127.0.0.1:9999/")
    assert api_base_url() == "http://127.0.0.1:9999"
    monkeypatch.delenv("API_BASE_URL")
    assert api_base_url() == DEFAULT_API_BASE_URL == "http://127.0.0.1:8000"


def test_api_error_carries_code_message_and_scan_id():
    api = _client(lambda r: httpx.Response(422, json={"error": {"code": "PARSE_ERROR", "message": "bad", "scan_id": 7}}))
    with pytest.raises(ApiError) as exc:
        api.create_scan("main.tf", b"x", 1)
    assert (exc.value.status, exc.value.code, exc.value.message, exc.value.scan_id) == (422, "PARSE_ERROR", "bad", 7)
    assert views.error_text(exc.value.code, exc.value.message) == "**PARSE_ERROR**: bad"


def test_non_structured_error_body_is_not_echoed():
    api = _client(lambda r: httpx.Response(500, text="Traceback: secret internals"))
    with pytest.raises(ApiError) as exc:
        api.list_scans()
    assert exc.value.code == UNEXPECTED and "secret" not in exc.value.message


def test_unreachable_api_is_reported_with_a_dashboard_code():
    def boom(request):
        raise httpx.ConnectError("refused")
    with pytest.raises(ApiError) as exc:
        _client(boom).health()
    assert exc.value.code == UNREACHABLE and exc.value.status is None


def test_create_scan_sends_one_file_part_and_policy_id():
    seen = {}

    def handler(request: httpx.Request):
        seen["path"], seen["body"] = request.url.path, request.content
        return httpx.Response(201, json={"scan_id": 1})
    assert _client(handler).create_scan("main.tf", b"resource", 3) == {"scan_id": 1}
    assert seen["path"] == "/api/scans"
    assert b'name="file"; filename="main.tf"' in seen["body"] and b'name="policy_id"' in seen["body"]


def test_list_controls_drops_empty_filters():
    seen = {}

    def handler(request: httpx.Request):
        seen["query"] = dict(request.url.params)
        return httpx.Response(200, json=[])
    _client(handler).list_controls(name="ssh", severity="", status=None)
    assert seen["query"] == {"name": "ssh"}


# ----------------------------------------------------------------------------- assessment verdict (§9, D113)

def _summary(fail=0, inc=0, ok=0, na=0, severity="None"):
    return {"outcome_counts": {"FAIL": fail, "INCONCLUSIVE": inc, "PASS": ok, "NOT_APPLICABLE": na},
            "highest_failed_severity": severity, "risk_score": 0.0 if (fail or ok) else None,
            "coverage": {"conclusive": fail + ok, "applicable": fail + ok + inc}}


@pytest.mark.parametrize(("counts", "level", "phrase"), [
    ({"fail": 2, "severity": "HIGH"}, "error", "2 control(s) failed"),
    ({"fail": 1, "inc": 3, "severity": "CRITICAL"}, "error", "assessment is also incomplete"),
    ({"inc": 8, "ok": 2}, "warning", "Incomplete assessment: this is not a clean result"),
    ({"inc": 1}, "warning", "1 of 1 applicable control(s)"),
    ({"ok": 10}, "success", "All 10 applicable control(s) passed"),
    ({"ok": 3, "na": 7}, "success", "7 control(s) had no in-scope resource"),
    ({"na": 4}, "info", "Nothing was assessed"),
])
def test_assessment_banner_states(counts, level, phrase):
    got_level, text = views.assessment_banner(_summary(**counts))
    assert got_level == level and phrase in text


@pytest.mark.parametrize("inc", [1, 8])
@pytest.mark.parametrize("ok", [0, 2, 10])
def test_any_inconclusive_control_is_never_presented_as_clean(inc, ok):
    """REQUIREMENTS §9: "A scan containing any INCONCLUSIVE control is never presented as fully clean"."""
    summary = _summary(inc=inc, ok=ok)
    assert views.assessment_banner(summary)[0] != "success"
    assert views.no_findings_message(summary)[0] != "success"
    assert views.assessment_label(summary).startswith("Incomplete")
    badge = views.severity_badge_html("None", inc)
    assert "assessment incomplete" in badge and views.SEVERITY_COLORS["None"] not in badge
    assert views.risk_gauge(summary).data[0].gauge.bar.color != views.SEVERITY_COLORS["None"]


def test_clean_scan_keeps_the_success_presentation():
    summary = _summary(ok=10)
    assert views.no_findings_message(summary) == ("success", "No findings: no control failed.")
    assert views.severity_badge_html("None", 0).count("assessment incomplete") == 0
    assert views.assessment_label(summary) == "Clean (all applicable passed)"


def test_gauge_title_says_partial_when_any_control_is_inconclusive():
    assert views.risk_gauge(_summary(ok=2, inc=8)).data[0].title.text == \
        "Risk score (partial: 2 of 10 controls conclusive)"
    assert views.risk_gauge(_summary(ok=10)).data[0].title.text == "Risk score"


@pytest.mark.parametrize(("summary", "status", "label"), [
    ({}, "FAILED", "Scan failed"),
    (_summary(fail=10, severity="CRITICAL"), "COMPLETED", "Findings (10 failed)"),
    (_summary(fail=1, inc=2, severity="LOW"), "COMPLETED", "Findings (1 failed, 2 inconclusive)"),
    (_summary(na=3), "COMPLETED", "Nothing assessed"),
])
def test_assessment_label(summary, status, label):
    assert views.assessment_label(summary, status) == label
