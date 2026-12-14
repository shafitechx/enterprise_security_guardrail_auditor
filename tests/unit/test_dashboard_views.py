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


# ----------------------------------------------------------------------------- PI-3: New Scan and Results (D115)

def test_every_allow_listed_evidence_key_has_a_human_label():
    assert set(views.EVIDENCE_LABELS) == set(views.EVIDENCE_KEYS)


def test_evidence_markdown_is_labelled_literal_and_allow_listed():
    md = views.evidence_markdown({"ingress_index": 0, "cidr": "0.0.0.0/0", "protocol": "-1", "raw_block": "leak",
                                  "observed_value": False})
    assert md.splitlines() == ["- **Ingress block**: `0`", "- **Protocol**: `-1`", "- **Source CIDR**: `0.0.0.0/0`",
                               "- **Observed value**: `false`"]
    assert "leak" not in md


def test_evidence_markdown_masks_nothing_new_and_neutralises_backticks_and_newlines():
    md = views.evidence_markdown({"masked_value": "AKIA****************", "observed_value": "a`b\nc"})
    assert "- **Masked value**: `AKIA****************`" in md
    assert "`a'b c`" in md


def test_evidence_markdown_lists_declarations_and_is_empty_without_evidence():
    md = views.evidence_markdown({"anchor": "aws_s3_bucket.a", "declarations": [
        {"source": "companion", "attribute": "acl", "outcome": "FAIL", "observed_value": "public-read"}]})
    assert "- **Bucket (anchor)**: `aws_s3_bucket.a`" in md
    assert ("- **Declaration 1**: attribute `acl`, observed_value `public-read`, outcome `FAIL`, source `companion`"
            in md)
    assert views.evidence_markdown(None) == "" and views.evidence_markdown({"unknown": 1}) == ""


def test_md_escape_neutralises_markdown_in_user_text():
    assert views.md_escape("**bold** [link](x) `c`\nnext") == r"\*\*bold\*\* \[link\]\(x\) \`c\` next"


@pytest.mark.parametrize(("value", "text"), [
    ("2026-12-13T22:24:07.431726", "2026-12-13 22:24 UTC"),
    ("2026-12-13 22:24:07", "2026-12-13 22:24 UTC"),
    ("2026-12-13T23:24:07+01:00", "2026-12-13 22:24 UTC"),
    ("2026-12-13T22:24:07Z", "2026-12-13 22:24 UTC"),
    (None, "–"), ("", "–"), ("not a date", "not a date"),
])
def test_format_timestamp(value, text):
    assert views.format_timestamp(value) == text


@pytest.mark.parametrize(("size", "text"), [(1048576, "1 MiB"), (1572864, "1.5 MiB"), (2048, "2 KiB"),
                                            (300, "300 bytes"), (None, "–"), (-1, "–")])
def test_format_bytes(size, text):
    assert views.format_bytes(size) == text


def test_upload_rules_state_the_effective_limit_and_the_no_execution_promise():
    rules = views.upload_rules({"effective_max_upload_bytes": 1048576})
    assert "up to 1 MiB" in rules and "never executed" in rules and "never stored" in rules
    assert "within the upload size limit" in views.upload_rules(None)


CONTROLS = [{"id": 1, "control_key": "A", "status": "ACTIVE", "severity": "LOW", "risk_weight": 1.0},
            {"id": 2, "control_key": "B", "status": "ACTIVE", "severity": "CRITICAL", "risk_weight": 10.0},
            {"id": 3, "control_key": "C", "status": "INACTIVE", "severity": "HIGH", "risk_weight": 5.0},
            {"id": 4, "control_key": "D", "status": "ARCHIVED", "severity": "HIGH", "risk_weight": 5.0}]


def test_policy_preview_lists_active_controls_by_severity_and_names_skipped_ones():
    policy = {"controls": [{"id": i, "control_key": k, "status": s}
                           for i, k, s in ((1, "A", "ACTIVE"), (2, "B", "ACTIVE"), (3, "C", "INACTIVE"),
                                           (4, "D", "ARCHIVED"))]}
    preview = views.policy_preview(policy, CONTROLS)
    assert [r["Control"] for r in preview["active"]] == ["B", "A"]
    assert preview["total_weight"] == 11.0 and preview["can_scan"] is True
    assert preview["skipped"] == ["C (inactive)", "D (archived)"]


def test_policy_preview_without_active_controls_cannot_scan():
    preview = views.policy_preview({"controls": [{"id": 3, "control_key": "C", "status": "INACTIVE"}]}, CONTROLS)
    assert preview["can_scan"] is False and preview["active"] == [] and preview["total_weight"] == 0


RESULTS = [{"control_key": "A", "resource_address": "aws_s3_bucket.logs", "outcome": "FAIL"},
           {"control_key": "A", "resource_address": "aws_s3_bucket.data", "outcome": "PASS"},
           {"control_key": "B", "resource_address": "aws_db_instance.db", "outcome": "INCONCLUSIVE"}]


@pytest.mark.parametrize(("outcomes", "control", "query", "expected"), [
    (None, None, "", 3),
    (["FAIL"], None, "", 1),
    (["FAIL", "PASS"], "A", "", 2),
    (None, "B", "", 1),
    (None, None, "S3_BUCKET", 2),
    (["PASS"], None, "logs", 0),
])
def test_filter_results(outcomes, control, query, expected):
    assert len(views.filter_results(RESULTS, outcomes, control, query)) == expected


def test_filter_findings_orders_by_severity_then_control_then_natural_resource_order():
    findings = [{"severity": "HIGH", "control_key": "B", "resource_address": "x"},
                {"severity": "CRITICAL", "control_key": "S", "resource_address": "f.tf:37"},
                {"severity": "CRITICAL", "control_key": "S", "resource_address": "f.tf:4"},
                {"severity": "LOW", "control_key": "A", "resource_address": "y"}]
    ordered = views.filter_findings(findings)
    assert [f["resource_address"] for f in ordered] == ["f.tf:4", "f.tf:37", "x", "y"]
    assert [f["severity"] for f in views.filter_findings(findings, ["HIGH", "LOW"])] == ["HIGH", "LOW"]
    assert views.filter_findings(findings, None, "B") == [findings[0]]


AGGREGATES = [{"control_key": "P", "outcome": "PASS", "severity": "HIGH", "weight_used": 5.0},
              {"control_key": "F", "outcome": "FAIL", "severity": "CRITICAL", "weight_used": 10.0},
              {"control_key": "I", "outcome": "INCONCLUSIVE", "severity": "LOW", "weight_used": 1.0},
              {"control_key": "N", "outcome": "NOT_APPLICABLE", "severity": "MEDIUM", "weight_used": 2.0}]


def test_score_breakdown_shows_how_each_weight_enters_the_formula():
    rows = views.score_breakdown_rows(AGGREGATES)
    assert [(r["Control"], r["Counts toward"]) for r in rows] == [
        ("F", "Numerator and denominator"), ("P", "Denominator only"),
        ("I", "Excluded: could not be decided"), ("N", "Excluded: nothing in scope")]
    numerator = sum(r["Weight used"] for r in rows if r["Counts toward"] == "Numerator and denominator")
    denominator = numerator + sum(r["Weight used"] for r in rows if r["Counts toward"] == "Denominator only")
    assert (numerator, denominator) == (10.0, 15.0)


def test_score_formula_markdown_gives_numbers_or_explains_na():
    md = views.score_formula_markdown(SCORED)
    assert "Numerator (weight of FAIL controls) = **15**" in md and "**37.50**" in md and "**38**" in md
    na = views.score_formula_markdown(NA)
    assert "Denominator = **0**" in na and "**N/A** (not 0)" in na


# ----------------------------------------------------------------------------- PI-4: Controls and Policies (D116)

@pytest.mark.parametrize(("key", "ok"), [("AWS-PROD", True), ("ABC", True), ("A" * 64, True), ("X1-2", True),
                                         ("ab", False), ("aws-prod", False), ("AWS PROD", False), ("A" * 65, False),
                                         ("", False), ("AWS_PROD", False)])
def test_policy_key_problem_matches_the_api_rule(key, ok):
    assert (views.policy_key_problem(key) is None) is ok


def test_status_options_never_offer_archiving_a_control_through_the_form():
    assert views.control_status_options("ACTIVE") == ("ACTIVE", "INACTIVE")
    assert views.control_status_options("INACTIVE") == ("ACTIVE", "INACTIVE")
    assert views.control_status_options("ARCHIVED") == ()
    assert views.policy_status_options("ACTIVE") == ("ACTIVE", "INACTIVE", "ARCHIVED")
    assert views.policy_status_options("ARCHIVED") == ()


def test_policy_picker_offers_archived_controls_only_when_already_in_the_policy():
    controls = [{"id": 1, "control_key": "A", "severity": "HIGH", "status": "ACTIVE"},
                {"id": 2, "control_key": "B", "severity": "LOW", "status": "INACTIVE"},
                {"id": 3, "control_key": "C", "severity": "MEDIUM", "status": "ARCHIVED"}]
    assert views.policy_control_options(controls, None) == {1: "A · HIGH", 2: "B · LOW (INACTIVE)"}
    assert views.policy_control_options(controls, {"control_ids": [3]})[3] == "C · MEDIUM (ARCHIVED)"
    assert 3 not in views.policy_control_options(controls, {"control_ids": [1]})


def test_policy_rows_count_controls_and_say_whether_the_policy_can_scan():
    policies = [
        {"id": 1, "policy_key": "P1", "name": "n", "status": "ACTIVE", "control_ids": [1, 2],
         "controls": [{"control_key": "A", "status": "ACTIVE"}, {"control_key": "B", "status": "ARCHIVED"}]},
        {"id": 2, "policy_key": "P2", "name": "n", "status": "ACTIVE", "control_ids": [2],
         "controls": [{"control_key": "B", "status": "ARCHIVED"}]},
        {"id": 3, "policy_key": "P3", "name": "n", "status": "INACTIVE", "control_ids": [1],
         "controls": [{"control_key": "A", "status": "ACTIVE"}]},
    ]
    rows = views.policy_rows(policies)
    assert [(r["Controls"], r["ACTIVE controls"], r["Ready to scan"]) for r in rows] == [
        (2, 1, "Yes"), (1, 0, "No"), (1, 1, "No")]
    assert rows[0]["Control keys"] == "A, B"
    assert views.policies_using(2, policies) == ["P1", "P2"] and views.policies_using(9, policies) == []


def test_parameter_hints_cover_every_evaluator_and_name_every_schema_field():
    from app.schemas.evaluator_params import PARAMS_BY_EVALUATOR
    from dashboard import ui

    assert set(ui.PARAMETER_HINTS) == set(PARAMS_BY_EVALUATOR)
    for evaluator, model in PARAMS_BY_EVALUATOR.items():
        for field in model.model_fields:
            assert f"`{field}`" in ui.PARAMETER_HINTS[evaluator], (evaluator, field)


# ----------------------------------------------------------------------------- PI-5: Dashboard and History (D117)

def _scan(i, status="COMPLETED", policy="AWS-PRODUCTION", filename="main.tf", **summary):
    return {"scan_id": i, "status": status, "filename": filename, "created_at": "2026-12-13T22:24:07.4",
            "error_code": "PARSE_ERROR" if status == "FAILED" else None,
            "summary": {"policy_key": policy, **summary}}


def test_latest_completed_skips_newer_failed_scans():
    scans = [_scan(3, "FAILED"), _scan(2), _scan(1)]
    assert views.latest_completed(scans)["scan_id"] == 2
    assert views.latest_completed([_scan(1, "FAILED")]) is None and views.latest_completed([]) is None


def test_findings_count_is_the_number_of_failing_resources():
    assert views.findings_count({"affected_resources_by_control": {"A": 2, "B": 1, "C": 0}}) == 3
    assert views.findings_count({}) == 0


def test_dashboard_kpis_before_and_after_scans():
    controls = [{"status": "ACTIVE"}] * 9 + [{"status": "ARCHIVED"}]
    policies = [{"id": 1, "policy_key": "P", "name": "n", "status": "ACTIVE", "control_ids": [1],
                 "controls": [{"control_key": "A", "status": "ACTIVE"}]}]
    assert views.dashboard_kpis([], controls, policies) == [
        ("Scans run", "0", "0 completed · 0 failed to parse"),
        ("ACTIVE controls", "9 of 10", "evaluated when their policy is used"),
        ("Policies ready to scan", "1 of 1", "ACTIVE with at least one ACTIVE control")]
    scans = [_scan(2, "FAILED"), _scan(1, outcome_counts={"FAIL": 2}, affected_resources_by_control={"A": 3, "B": 1})]
    kpis = views.dashboard_kpis(scans, controls, policies)
    assert kpis[0] == ("Scans run", "2", "1 completed · 1 failed to parse")
    assert kpis[1] == ("Findings in latest scan", "4", "2 failed control(s)")


def test_scan_rows_show_verdict_and_readable_time():
    (row,) = views.scan_rows([_scan(1, outcome_counts={"INCONCLUSIVE": 2, "PASS": 1}, risk_score_display=0)])
    assert row["Assessment"] == "Incomplete (2 inconclusive)" and row["Created (UTC)"] == "2026-12-13 22:24 UTC"
    assert row["Risk score"] == "0" and row["Policy"] == "AWS-PRODUCTION"


@pytest.mark.parametrize(("status", "policy", "query", "ids"), [
    (None, None, "", [3, 2, 1]), ("FAILED", None, "", [3]), (None, "AWS-STORAGE", "", [2]),
    (None, None, "SECURE", [1]), ("COMPLETED", "AWS-PRODUCTION", "", [1]),
])
def test_filter_scans(status, policy, query, ids):
    scans = [_scan(3, "FAILED", filename="bad.tf"), _scan(2, policy="AWS-STORAGE", filename="s3.tf"),
             _scan(1, filename="secure.tf")]
    assert [s["scan_id"] for s in views.filter_scans(scans, status, policy, query)] == ids


SNAPSHOT = {
    "schema_version": "1",
    "app": {"version": "0.1.0", "git_commit": "abc1234", "python_hcl2": "8.2.0", "normalizer_schema": "1",
            "evaluator_schema": "1"},
    "source": {"filename": "main.tf", "sha256": "f" * 64, "byte_size": 2048},
    "policy": {"policy_key": "P", "name": "Policy", "status": "ACTIVE", "control_keys": ["A", "B", "C"]},
    "controls": [
        {"control_key": "A", "severity": "HIGH", "risk_weight": 5.0, "weight_used": 5.0, "status_at_scan": "ACTIVE"},
        {"control_key": "B", "severity": "LOW", "risk_weight": 1.0, "weight_used": 1.0, "status_at_scan": "ACTIVE"},
        {"control_key": "C", "severity": "LOW", "risk_weight": 1.0, "weight_used": None,
         "status_at_scan": "INACTIVE"}],
    "skipped": [{"control_key": "C", "reason": "skipped (inactive)"}],
    "settings": {"severity_weights": {"CRITICAL": 10.0, "HIGH": 5.0}, "max_upload_bytes": 1048576,
                 "max_upload_bytes_source": "setting"},
    "scan": {"status": "COMPLETED", "error_code": None, "created_at": "2026-12-13T22:24:07",
             "completed_at": "2026-12-13T22:24:08"},
}


def test_snapshot_overview_is_readable_metadata():
    rows = {r["Item"]: r["Value"] for r in views.snapshot_overview(SNAPSHOT)}
    assert rows["File"] == "main.tf" and rows["Size"] == "2 KiB" and rows["SHA-256"] == "f" * 64
    assert rows["Policy"] == "P: Policy" and rows["Controls in policy"] == "3"
    assert rows["Skipped controls"] == "C (skipped (inactive))"
    assert rows["Default severity weights"] == "CRITICAL 10, HIGH 5"
    assert rows["Upload limit"] == "1 MiB (source: setting)" and rows["Completed"] == "2026-12-13 22:24 UTC"
    assert all(isinstance(v, str) for v in rows.values())
    assert views.snapshot_overview({})  # an empty snapshot still renders


def test_snapshot_control_rows_compare_scan_time_with_now():
    current = [{"control_key": "A", "risk_weight": 7.0, "severity": "HIGH", "status": "ACTIVE"},
               {"control_key": "B", "risk_weight": 1.0, "severity": "LOW", "status": "ACTIVE"}]
    rows = {r["Control"]: r for r in views.snapshot_control_rows(SNAPSHOT, current)}
    assert (rows["A"]["Weight used"], rows["A"]["Weight now"], rows["A"]["Changed since this scan"]) == ("5", "7", "Yes")
    assert rows["B"]["Changed since this scan"] == "No"
    assert rows["C"]["Weight used"] == "not evaluated" and rows["C"]["Weight now"] == "–"


# ----------------------------------------------------------------------------- PI-7: create a control, shared client

@pytest.mark.parametrize(("key", "ok"), [("TF-AWS-X", True), ("ABC", True), ("tf-aws-x", False), ("AB", False),
                                         ("TF_AWS", False), ("", False)])
def test_control_key_problem_matches_the_api_rule(key, ok):
    assert (views.control_key_problem(key) is None) is ok


def test_parse_resource_types():
    assert views.parse_resource_types(" aws_s3_bucket, aws_s3_bucket_acl ,\naws_x,, ") == [
        "aws_s3_bucket", "aws_s3_bucket_acl", "aws_x"]
    assert views.parse_resource_types("") == []


def test_every_evaluator_has_a_create_template():
    from app.schemas.evaluator_params import PARAMS_BY_EVALUATOR
    from dashboard import ui

    assert set(ui.CONTROL_TEMPLATES) == set(PARAMS_BY_EVALUATOR)


def test_shared_client_reuses_one_connection_pool_per_base_url():
    from dashboard.api_client import shared_client

    a = shared_client("http://127.0.0.1:65001")
    assert shared_client("http://127.0.0.1:65001") is a
    assert shared_client("http://127.0.0.1:65002") is not a
    assert a.base_url == "http://127.0.0.1:65001"



# ----------------------------------------------------------------------------- display fixes (D120)

def test_coverage_metric_short_value_and_caption():
    assert views.coverage_metric({"coverage": {"conclusive": 2, "applicable": 10, "display": "long"}}) == (
        "2 of 10", "Applicable controls conclusively assessed (PASS or FAIL).")
    value, note = views.coverage_metric({"coverage": {"conclusive": 0, "applicable": 0, "display": "N/A"}})
    assert value == "N/A" and "nothing to assess" in note
    assert views.coverage_metric({})[0] == "N/A"


@pytest.mark.parametrize(("limit", "mb"), [(1048576, 1), (1, 1), (1048577, 2), (5 * 1048576, 5), (None, None),
                                           (0, None), (-5, None), ("1048576", None), (True, None)])
def test_upload_limit_mb_rounds_up_so_the_api_stays_the_authority(limit, mb):
    assert views.upload_limit_mb({"effective_max_upload_bytes": limit}) == mb
    assert views.upload_limit_mb(None) is None
