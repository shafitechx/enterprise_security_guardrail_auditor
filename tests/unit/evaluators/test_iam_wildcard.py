"""iam_wildcard evaluator (REQUIREMENTS §8.3, §7.3–§7.5) — Appendix A rows I1–I15 plus edge cases.

Tests use TF-AWS-IAM-WILDCARD from the seed data (§11.2) and run through ``run_control`` (registry → existence
guard → evaluator → global redaction pass). Policy documents are written as literal JSON strings, heredocs and
the jsonencode forms proven in Phase 0 (spikes/README.md, tests/fixtures/parser_contract/05_jsonencode.tf).
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from app.engine.aggregation import aggregate_outcome
from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.results import ControlSpec, ResultRecord, ScanContext
from app.engine.runner import run_control
from app.seed.data import SEED_CONTROLS

IAM = "TF-AWS-IAM-WILDCARD"
SPEC = ControlSpec.from_mapping(next(c for c in SEED_CONTROLS if c["control_key"] == IAM))
EVIDENCE_KEYS = {"statement_index", "effect", "action", "resource"}
FAKE_SECRET = "hunter2-fake-iam-secret"
SAMPLES = Path(__file__).resolve().parents[2] / "fixtures" / "parser_contract"


def run(src: str) -> list[ResultRecord]:
    return run_control(SPEC, normalize(parse_hcl(src)), ScanContext(filename="main.tf", source=src))


def one(src: str) -> ResultRecord:
    results = run(src)
    assert len(results) == 1, results
    return results[0]


def hcl_string(doc: object) -> str:
    """A literal HCL string containing JSON (quotes escaped), e.g. policy = "{\\"Version\\":...}"."""
    return json.dumps(json.dumps(doc))


def policy(doc: object, rtype: str = "aws_iam_policy", name: str = "p") -> str:
    return f'resource "{rtype}" "{name}" {{\n  policy = {hcl_string(doc)}\n}}\n'


def stmt(effect="Allow", action="*", resource="*", **extra) -> dict:
    s = {"Effect": effect, "Action": action, "Resource": resource}
    s.update(extra)
    return {k: v for k, v in s.items() if v is not None}


def doc(*statements: dict, single: bool = False) -> dict:
    return {"Version": "2012-10-17", "Statement": statements[0] if single else list(statements)}


def results_text(results) -> str:
    return json.dumps([asdict(r) for r in results], default=str)


def assert_no_source_or_secret(results, src: str, *secrets: str) -> None:
    text = results_text(results)
    for s in secrets:
        assert s not in text
    for line in src.splitlines():
        line = line.strip()
        if len(line) >= 12:
            assert line not in text, line


# ----------------------------------------------------------------------------- Appendix A rows

def test_I1_allow_star_star_fails():
    r = one(policy(doc(stmt())))
    assert r.outcome == "FAIL"
    assert r.resource_address == "aws_iam_policy.p"
    assert r.evidence == {"statement_index": 0, "effect": "Allow", "action": "*", "resource": "*"}


def test_I2_deny_star_star_passes():
    r = one(policy(doc(stmt(effect="Deny"))))
    assert r.outcome == "PASS" and r.evidence == {}


def test_I3_action_list_containing_star_fails():
    r = one(policy(doc(stmt(action=["s3:GetObject", "*"]))))
    assert r.outcome == "FAIL" and r.evidence["action"] == "*"


def test_I4_service_wildcard_is_not_a_wildcard():
    assert one(policy(doc(stmt(action="s3:*")))).outcome == "PASS"


def test_I5_arn_resource_pattern_is_not_a_wildcard():
    assert one(policy(doc(stmt(resource="arn:aws:s3:::b/*")))).outcome == "PASS"


def test_I6_statement_as_single_object_fails():
    assert one(policy(doc(stmt(), single=True))).outcome == "FAIL"


def test_I7_allow_star_star_plus_deny_star_star_fails():
    r = one(policy(doc(stmt(effect="Deny"), stmt())))
    assert r.outcome == "FAIL" and r.evidence["statement_index"] == 1


def test_I8_allow_with_not_action_is_inconclusive():
    r = one(policy(doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})))
    assert r.outcome == "INCONCLUSIVE" and "NotAction" in r.explanation
    assert set(r.evidence) <= EVIDENCE_KEYS


def test_I9_policy_document_data_source_reference_is_inconclusive():
    r = one('resource "aws_iam_policy" "p" {\n  policy = data.aws_iam_policy_document.x.json\n}\n')
    assert r.outcome == "INCONCLUSIVE" and "reference" in r.explanation


def test_I10_heredoc_with_interpolation_is_inconclusive():
    src = ('resource "aws_iam_policy" "p" {\n  policy = <<EOT\n{"Version": "2012-10-17", "Statement": '
           '[{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::${var.bucket}/*"}]}\nEOT\n}\n')
    r = one(src)
    assert r.outcome == "INCONCLUSIVE" and "interpolation" in r.explanation


def test_I11_literal_policy_that_is_not_valid_json_is_inconclusive():
    r = one('resource "aws_iam_policy" "p" {\n  policy = "{not valid json"\n}\n')
    assert r.outcome == "INCONCLUSIVE" and "not valid JSON" in r.explanation


def test_I12_statement_missing_effect_is_inconclusive():
    r = one(policy(doc({"Action": "*", "Resource": "*"})))
    assert r.outcome == "INCONCLUSIVE" and "Effect" in r.explanation


def test_I13_supported_jsonencode_form_allow_star_star_fails():
    src = ('resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Version = "2012-10-17"\n'
           '    Statement = [\n      {\n        Effect   = "Allow"\n        Action   = "*"\n'
           '        Resource = "*"\n      },\n    ]\n  })\n}\n')
    r = one(src)
    assert r.outcome == "FAIL"
    assert r.evidence == {"statement_index": 0, "effect": "Allow", "action": "*", "resource": "*"}


def test_I14_role_with_inline_policy_block_is_inconclusive():
    src = ('resource "aws_iam_role" "r" {\n  assume_role_policy = "{}"\n  inline_policy {\n    name = "p"\n'
           f'    policy = {hcl_string(doc(stmt()))}\n  }}\n}}\n')
    r = one(src)
    assert (r.resource_address, r.outcome) == ("aws_iam_role.r", "INCONCLUSIVE")
    assert r.explanation == "inline role policy not analysed"


def test_I15_role_without_inline_policy_and_no_policy_resources_is_not_applicable():
    src = f'resource "aws_iam_role" "r" {{\n  assume_role_policy = {hcl_string(doc(stmt()))}\n}}\n'
    results = run(src)
    assert results == []  # trust policy out of scope; no result for this control
    assert aggregate_outcome([r.outcome for r in results]) == "NOT_APPLICABLE"


# ----------------------------------------------------------------------------- resource types

@pytest.mark.parametrize("rtype", ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
                                   "aws_iam_group_policy"])
def test_every_configured_policy_resource_type_is_evaluated(rtype):
    r = one(policy(doc(stmt()), rtype=rtype))
    assert (r.resource_address, r.outcome) == (f"{rtype}.p", "FAIL")


def test_role_with_dynamic_inline_policy_is_inconclusive():
    src = ('resource "aws_iam_role" "r" {\n  dynamic "inline_policy" {\n    for_each = var.p\n'
           '    content {}\n  }\n}\n')
    assert one(src).outcome == "INCONCLUSIVE"


@pytest.mark.parametrize("head", ["for_each = var.roles", "count = var.enabled ? 1 : 0"])
def test_role_with_unknown_existence_and_no_inline_policy_has_no_result(head):
    """D69: the existence guard does not apply to aws_iam_role; without inline_policy it never yields a result."""
    assert run(f'resource "aws_iam_role" "r" {{\n  {head}\n  assume_role_policy = "{{}}"\n}}\n') == []


def test_role_with_unknown_existence_and_inline_policy_is_inconclusive():
    src = 'resource "aws_iam_role" "r" {\n  for_each = var.roles\n  inline_policy {\n    policy = "{}"\n  }\n}\n'
    assert one(src).outcome == "INCONCLUSIVE"


def test_missing_policy_attribute_is_inconclusive():
    r = one('resource "aws_iam_policy" "p" {\n  name = "x"\n}\n')
    assert r.outcome == "INCONCLUSIVE" and "missing" in r.explanation


@pytest.mark.parametrize(("head", "reason"), [("count = var.c ? 1 : 0", "count"), ("for_each = var.m", "for_each")])
def test_unknown_existence_is_inconclusive(head, reason):
    src = f'resource "aws_iam_policy" "p" {{\n  {head}\n  policy = {hcl_string(doc(stmt()))}\n}}\n'
    r = one(src)
    assert r.outcome == "INCONCLUSIVE" and reason in r.explanation


def test_literal_count_zero_policy_is_excluded():
    assert run(f'resource "aws_iam_policy" "p" {{\n  count = 0\n  policy = {hcl_string(doc(stmt()))}\n}}\n') == []


def test_each_policy_resource_gets_its_own_result():
    src = policy(doc(stmt()), name="a") + policy(doc(stmt(effect="Deny")), name="b")
    results = run(src)
    assert [(r.resource_address, r.outcome, r.source_location) for r in results] == [
        ("aws_iam_policy.a", "FAIL", "1"), ("aws_iam_policy.b", "PASS", "4")]


# ----------------------------------------------------------------------------- wildcard matching & forms

@pytest.mark.parametrize(("action", "resource", "expected"), [
    ("*", "*", "FAIL"), (["*"], ["*"], "FAIL"), (["s3:GetObject", "*"], ["arn:aws:s3:::b", "*"], "FAIL"),
    ("*", ["arn:aws:s3:::b/*"], "PASS"), ("s3:*", "*", "PASS"), ("iam:*", "*", "PASS"), ("*:*", "*", "PASS"),
    ("*", "arn:aws:s3:::*", "PASS"), (" *", "*", "PASS"), ("**", "*", "PASS"), ([], "*", "PASS"),
    ("*", [], "PASS"),
])
def test_wildcard_is_exact_star_in_string_or_list(action, resource, expected):
    assert one(policy(doc(stmt(action=action, resource=resource)))).outcome == expected


def test_allow_with_not_resource_is_inconclusive():
    r = one(policy(doc({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::b"})))
    assert r.outcome == "INCONCLUSIVE" and "NotResource" in r.explanation


def test_deny_with_not_action_passes():
    assert one(policy(doc({"Effect": "Deny", "NotAction": "*", "Resource": "*"}))).outcome == "PASS"


@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Resource": "*"},                    # no Action / NotAction
    {"Effect": "Allow", "Action": "*"},                      # no Resource / NotResource
    {"Effect": "Deny", "Action": "*"},                       # D65: structure rule applies to Deny too
    {"Effect": "allow", "Action": "*", "Resource": "*"},     # D66: Effect is case-sensitive
    {"Effect": "Maybe", "Action": "*", "Resource": "*"},
    {"Effect": True, "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": 7, "Resource": "*"},       # non-string Action literal
])
def test_malformed_statements_are_inconclusive(statement):
    assert one(policy(doc(statement))).outcome == "INCONCLUSIVE"


@pytest.mark.parametrize("document", [
    {"Version": "2012-10-17"},                               # no Statement
    {"Version": "2012-10-17", "Statement": []},              # D67: empty statement list
    {"Version": "2012-10-17", "Statement": "Allow"},         # Statement not object/list
    {"Version": "2012-10-17", "Statement": ["not-an-object"]},
    ["not", "an", "object"],                                 # document not an object
])
def test_malformed_documents_are_inconclusive(document):
    assert one(policy(document)).outcome == "INCONCLUSIVE"


def test_malformed_statement_beside_allow_star_star_still_fails():
    """§7.5: FAIL precedence within one policy."""
    assert one(policy(doc({"Effect": "Allow"}, stmt()))).outcome == "FAIL"


# ----------------------------------------------------------------------------- literal JSON, heredocs, jsonencode

def test_literal_json_string_policy():
    assert one(policy(doc(stmt()))).outcome == "FAIL"


def test_plain_heredoc_policy_fails_and_indented_heredoc_deny_passes():
    rs = {r.resource_address: r.outcome for r in run((SAMPLES / "06_heredoc.tf").read_text())}
    assert rs == {"aws_iam_policy.heredoc_plain": "FAIL", "aws_iam_policy.heredoc_indented": "PASS",
                  "aws_iam_policy.heredoc_interp": "INCONCLUSIVE"}


def test_phase0_jsonencode_and_reference_forms():
    """Every form recorded in the Phase 0 spike sample 05_jsonencode.tf."""
    rs = {r.resource_address: r.outcome for r in run((SAMPLES / "05_jsonencode.tf").read_text())}
    assert rs == {
        "aws_iam_policy.je_object": "FAIL",            # object with Statement list
        "aws_iam_policy.je_list_action": "FAIL",       # Action/Resource lists
        "aws_iam_policy.je_single_statement": "FAIL",  # Statement as a single object
        "aws_iam_policy.je_with_var": "INCONCLUSIVE",  # Action "*" + Resource var.arn
        "aws_iam_policy.je_quoted_keys": "FAIL",       # "Key" : value colon syntax
        "aws_iam_policy.je_for_expr": "INCONCLUSIVE",  # for-expression Statement
        "aws_iam_policy.json_string": "FAIL",          # literal JSON string
        "aws_iam_policy.data_doc": "INCONCLUSIVE",     # data.aws_iam_policy_document
        "aws_iam_policy.file_fn": "INCONCLUSIVE",      # file()
    }


@pytest.mark.parametrize("expr", ['jsonencode(var.doc)', 'templatefile("p.json", {})', 'file("p.json")',
                                  'merge(jsonencode({a = 1}), {})', "var.policy", "local.policy_json"])
def test_unsupported_policy_expressions_are_inconclusive(expr):
    assert one(f'resource "aws_iam_policy" "p" {{\n  policy = {expr}\n}}\n').outcome == "INCONCLUSIVE"


def test_jsonencode_with_unresolved_action_but_resource_not_wildcard_passes():
    """D68 (three-valued AND, as D57): a definitely non-wildcard Resource proves the statement cannot FAIL."""
    src = ('resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", '
           'Action = var.actions, Resource = "arn:aws:s3:::b" }]\n  })\n}\n')
    assert one(src).outcome == "PASS"


def test_jsonencode_unresolved_list_element_beside_star_still_fails():
    src = ('resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Statement = [{ Effect = "Allow", '
           'Action = ["*", var.extra], Resource = "*" }]\n  })\n}\n')
    assert one(src).outcome == "FAIL"


def test_jsonencode_unresolved_effect_is_inconclusive():
    src = ('resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Statement = [{ Effect = var.effect, '
           'Action = "*", Resource = "*" }]\n  })\n}\n')
    assert one(src).outcome == "INCONCLUSIVE"


# ----------------------------------------------------------------------------- evidence & leakage

def test_evidence_keys_are_allow_listed_and_never_the_full_document():
    srcs = [policy(doc(stmt())), policy(doc(stmt(effect="Deny"))), policy(doc({"Effect": "Allow"})),
            'resource "aws_iam_policy" "p" {\n  policy = "{bad"\n}\n',
            'resource "aws_iam_role" "r" {\n  inline_policy {\n    policy = "{}"\n  }\n}\n']
    for src in srcs:
        for r in run(src):
            assert set(r.evidence) <= EVIDENCE_KEYS, r.evidence
            assert "Statement" not in results_text([r]) and "Version" not in results_text([r])


def test_no_source_text_or_secret_values_appear_in_any_result():
    secret_doc = doc(stmt(Sid=f"{FAKE_SECRET}-sid", Condition={"StringEquals": {"aws:Referer": FAKE_SECRET}}),
                     stmt(effect="Allow", action=f"s3:{FAKE_SECRET}", resource=f"arn:aws:s3:::{FAKE_SECRET}"))
    src = policy(secret_doc, name="a")
    src += f'resource "aws_iam_policy" "b" {{\n  description = "{FAKE_SECRET}"\n  policy = "{{{FAKE_SECRET}"\n}}\n'
    src += ('resource "aws_iam_role" "r" {\n  inline_policy {\n'
            f'    policy = {hcl_string(doc(stmt(Sid=FAKE_SECRET)))}\n  }}\n}}\n')
    results = run(src)
    assert [r.outcome for r in results] == ["FAIL", "INCONCLUSIVE", "INCONCLUSIVE"]
    assert_no_source_or_secret(results, src, FAKE_SECRET)


def test_results_are_json_serialisable_records_with_control_key():
    for r in run(policy(doc(stmt()))):
        json.dumps(asdict(r))
        assert r.control_key == IAM
