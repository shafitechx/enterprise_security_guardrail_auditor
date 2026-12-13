"""attribute_match evaluator (REQUIREMENTS §8.1, §7.3, §7.4, §11.1) — Appendix A rows A1–A14 plus edge cases.

Every test runs through the engine entry point ``run_control`` (registry → existence guard → evaluator →
global redaction pass), the same path the scan pipeline uses. Controls come from the seed data (§11.2).
"""
from __future__ import annotations

import json
from dataclasses import asdict, replace

import pytest

from app.engine.aggregation import aggregate_outcome
from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.results import ControlSpec, ResultRecord, ScanContext
from app.engine.runner import run_control
from app.seed.data import SEED_CONTROLS

FAKE_SECRET = "hunter2-fake-db-password"
SEEDS = {c["control_key"]: c for c in SEED_CONTROLS}
RDS, EBS, TRAIL = "TF-AWS-RDS-PUBLIC", "TF-AWS-EBS-ENCRYPT", "TF-AWS-CLOUDTRAIL"


def spec(control_key: str, **overrides) -> ControlSpec:
    s = ControlSpec.from_mapping(SEEDS[control_key])
    return replace(s, **overrides) if overrides else s


def run(src: str, control: ControlSpec | str) -> list[ResultRecord]:
    control = spec(control) if isinstance(control, str) else control
    doc = normalize(parse_hcl(src))
    return run_control(control, doc, ScanContext(filename="main.tf", source=src))


def one(src: str, control: ControlSpec | str) -> ResultRecord:
    results = run(src, control)
    assert len(results) == 1, results
    return results[0]


def rds(body: str, name: str = "db") -> str:
    return f'resource "aws_db_instance" "{name}" {{\n{body}\n}}\n'


def results_text(results: list[ResultRecord]) -> str:
    return json.dumps([asdict(r) for r in results], default=str)


def assert_no_source_or_secret(results: list[ResultRecord], src: str, *secrets: str) -> None:
    """No secret value and no line of source text may appear anywhere in the results."""
    text = results_text(results)
    for secret in secrets:
        assert secret not in text
    for line in src.splitlines():
        line = line.strip()
        if len(line) >= 12:  # skip trivial lines such as "}" that cannot identify source
            assert line not in text, line


# ----------------------------------------------------------------------------- Appendix A rows

def test_A1_rds_publicly_accessible_true_fails():
    r = one(rds("  publicly_accessible = true"), RDS)
    assert r.outcome == "FAIL"
    assert r.resource_address == "aws_db_instance.db"
    assert r.evidence == {"attribute": "publicly_accessible", "observed_value": True}


def test_A2_rds_publicly_accessible_false_passes():
    r = one(rds("  publicly_accessible = false"), RDS)
    assert r.outcome == "PASS"
    assert r.evidence == {"attribute": "publicly_accessible", "observed_value": False}


def test_A3_rds_attribute_absent_passes_via_on_missing():
    r = one(rds('  engine = "postgres"'), RDS)
    assert r.outcome == "PASS"
    assert r.evidence == {"attribute": "publicly_accessible", "observed_value": None}
    assert "not declared" in r.explanation and "on_missing = PASS" in r.explanation


def test_A4_rds_unresolved_reference_is_inconclusive():
    r = one(rds("  publicly_accessible = var.public"), RDS)
    assert r.outcome == "INCONCLUSIVE"
    assert r.evidence == {"attribute": "publicly_accessible", "observed_value": None}
    assert "unresolved" in r.explanation


def test_A5_ebs_encrypted_true_passes():
    r = one('resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n', EBS)
    assert r.outcome == "PASS"
    assert r.evidence == {"attribute": "encrypted", "observed_value": True}


def test_A6_ebs_encrypted_false_fails():
    r = one('resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n', EBS)
    assert r.outcome == "FAIL"
    assert r.evidence == {"attribute": "encrypted", "observed_value": False}


def test_A7_ebs_attribute_absent_fails_via_on_missing():
    r = one('resource "aws_ebs_volume" "v" {\n  size = 10\n}\n', EBS)
    assert r.outcome == "FAIL"
    assert "on_missing = FAIL" in r.explanation


def test_A8_cloudtrail_enable_logging_false_fails():
    r = one('resource "aws_cloudtrail" "t" {\n  enable_logging = false\n}\n', TRAIL)
    assert r.outcome == "FAIL"
    assert r.evidence == {"attribute": "enable_logging", "observed_value": False}


def test_A9_cloudtrail_attribute_absent_passes_via_on_missing():
    r = one('resource "aws_cloudtrail" "t" {\n  name = "trail"\n}\n', TRAIL)
    assert r.outcome == "PASS"
    assert "on_missing = PASS" in r.explanation


def test_A10_only_rds_with_literal_count_zero_is_not_applicable():
    results = run(rds("  count = 0\n  publicly_accessible = true"), RDS)
    assert results == []
    assert aggregate_outcome([r.outcome for r in results]) == "NOT_APPLICABLE"


def test_A11_rds_literal_count_one_public_true_fails():
    r = one(rds("  count = 1\n  publicly_accessible = true"), RDS)
    assert r.outcome == "FAIL"


def test_A12_rds_conditional_count_is_inconclusive():
    r = one(rds("  count = var.create ? 1 : 0\n  publicly_accessible = true"), RDS)
    assert r.outcome == "INCONCLUSIVE"
    assert "count" in r.explanation


def test_A13_rds_for_each_is_inconclusive():
    r = one(rds('  for_each = toset(["a", "b"])\n  publicly_accessible = true'), RDS)
    assert r.outcome == "INCONCLUSIVE"
    assert "for_each" in r.explanation


def test_A14_rds_with_secret_password_passes_and_evidence_holds_only_the_configured_attribute():
    """A14 (attribute_match part): RDS PASS; evidence contains only publicly_accessible; the password literal
    never appears in the result. The separate secret FAIL is asserted in the secret_pattern tests (A14 there)."""
    src = rds(f'  password = "{FAKE_SECRET}"\n  publicly_accessible = false')
    results = run(src, RDS)
    assert len(results) == 1 and results[0].outcome == "PASS"
    assert results[0].evidence == {"attribute": "publicly_accessible", "observed_value": False}
    assert_no_source_or_secret(results, src, FAKE_SECRET)


# ----------------------------------------------------------------------------- §8.1 edge cases

def test_each_applicable_resource_gets_its_own_result_and_line():
    src = rds("  publicly_accessible = true", "a") + "\n" + rds("  publicly_accessible = false", "b")
    results = run(src, RDS)
    assert [(r.resource_address, r.outcome, r.source_location) for r in results] == [
        ("aws_db_instance.a", "FAIL", "1"), ("aws_db_instance.b", "PASS", "5")]
    assert aggregate_outcome([r.outcome for r in results]) == "FAIL"


def test_out_of_scope_resource_types_are_ignored():
    assert run('resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n', RDS) == []


@pytest.mark.parametrize("value", ['"true"', "1", '"yes"'])
def test_type_mismatch_is_inconclusive_not_coerced(value):
    """D14: Terraform type conversion is not simulated; "true" / 1 against the bool true → INCONCLUSIVE."""
    r = one(rds(f"  publicly_accessible = {value}"), RDS)
    assert r.outcome == "INCONCLUSIVE"
    assert "type" in r.explanation


@pytest.mark.parametrize(("value", "reason"), [
    ("null", "null"), ('"${var.x}"', "interpolation"), ("local.flag", "reference"),
    ("data.x.y.z", "reference"), ("var.a ? true : false", "expression"),
])
def test_unresolved_values_are_always_inconclusive_and_never_use_on_missing(value, reason):
    """§7.4: unresolved → INCONCLUSIVE; on_missing does not apply (EBS on_missing would say FAIL)."""
    r = one(f'resource "aws_ebs_volume" "v" {{\n  encrypted = {value}\n}}\n', EBS)
    assert r.outcome == "INCONCLUSIVE"
    assert reason in r.explanation


def test_block_or_object_value_is_inconclusive():
    r = one(rds("  publicly_accessible {\n    x = 1\n  }"), RDS)
    assert r.outcome == "INCONCLUSIVE"
    r2 = one(rds("  publicly_accessible = { x = 1 }"), RDS)
    assert r2.outcome == "INCONCLUSIVE"


def test_dynamic_block_with_the_attribute_name_is_inconclusive_not_missing():
    src = 'resource "aws_ebs_volume" "v" {\n  dynamic "encrypted" {\n    for_each = var.x\n    content {}\n  }\n}\n'
    r = one(src, EBS)
    assert r.outcome == "INCONCLUSIVE"


# operators and quantifier (custom specs; parameters validated by the registry schema)

def custom(attribute: str, operator: str, value, on_missing="PASS", quantifier=None) -> ControlSpec:
    params = {"attribute": attribute, "fail_when": {"operator": operator, "value": value}, "on_missing": on_missing}
    if quantifier:
        params["quantifier"] = quantifier
    return spec(RDS, parameters=params)


@pytest.mark.parametrize(("operator", "value", "observed", "expected"), [
    ("equals", "gp2", '"gp2"', "FAIL"), ("equals", "gp2", '"gp3"', "PASS"),
    ("not_equals", "gp3", '"gp2"', "FAIL"), ("not_equals", "gp3", '"gp3"', "PASS"),
    ("in", ["gp2", "standard"], '"standard"', "FAIL"), ("in", ["gp2", "standard"], '"gp3"', "PASS"),
    ("not_in", ["gp3", "io2"], '"gp2"', "FAIL"), ("not_in", ["gp3", "io2"], '"io2"', "PASS"),
    ("equals", 5, "5", "FAIL"), ("equals", 5, "5.0", "FAIL"), ("equals", 5, "6", "PASS"),
    ("in", [1, 2], '"1"', "INCONCLUSIVE"),
])
def test_operators(operator, value, observed, expected):
    assert one(rds(f"  storage_type = {observed}"), custom("storage_type", operator, value)).outcome == expected


def test_bool_is_not_a_number():
    """Python's True == 1 must not leak in: a number compared with a bool expectation is a type mismatch."""
    assert one(rds("  flag = 1"), custom("flag", "equals", True)).outcome == "INCONCLUSIVE"
    assert one(rds("  flag = true"), custom("flag", "equals", 1)).outcome == "INCONCLUSIVE"


@pytest.mark.parametrize(("observed", "quantifier", "expected"), [
    ('["a", "bad"]', None, "FAIL"),            # any (default): one element matches
    ('["a", "b"]', None, "PASS"),
    ('["a", var.x]', None, "INCONCLUSIVE"),    # no literal match, one unresolved
    ('["bad", var.x]', None, "FAIL"),          # FAIL precedence (§7.5)
    ("[]", None, "PASS"),                      # nothing matches
    ('["bad", "bad"]', "all", "FAIL"),
    ('["bad", "ok"]', "all", "PASS"),
    ('["bad", var.x]', "all", "INCONCLUSIVE"),
    ('["ok", var.x]', "all", "PASS"),          # one literal non-match decides "all"
    ("[]", "all", "INCONCLUSIVE"),             # D50: vacuous "all" is not decided
    ('["bad", 1]', None, "FAIL"),
    ('["ok", 1]', None, "INCONCLUSIVE"),       # mismatched element is undecided
])
def test_list_values_with_quantifier(observed, quantifier, expected):
    control = custom("tags_list", "equals", "bad", quantifier=quantifier)
    r = one(rds(f"  tags_list = {observed}"), control)
    assert r.outcome == expected


def test_list_evidence_contains_only_safe_literals():
    r = one(rds('  tags_list = ["a", var.x, "bad"]'), custom("tags_list", "equals", "bad"))
    assert r.evidence == {"attribute": "tags_list", "observed_value": ["a", None, "bad"]}


# ----------------------------------------------------------------------------- evidence & redaction

@pytest.mark.parametrize("attribute", ["password", "master_password", "api_token", "secret_string", "kms_key_id",
                                       "credentials"])
def test_secret_named_attribute_value_is_masked(attribute):
    src = rds(f'  {attribute} = "{FAKE_SECRET}"')
    results = run(src, custom(attribute, "equals", "something-else"))
    assert results[0].evidence == {"attribute": attribute, "observed_value": "********"}
    assert_no_source_or_secret(results, src, FAKE_SECRET)


def test_global_redaction_masks_secret_looking_values_in_any_attribute():
    """Defence in depth: an AWS key ID in a non-secret-named attribute is still masked by the global pass."""
    src = rds('  description = "AKIAIOSFODNN7EXAMPLE"')
    results = run(src, custom("description", "equals", "x"))
    assert results[0].evidence["observed_value"] == "AKIA****************"
    assert "AKIAIOSFODNN7EXAMPLE" not in results_text(results)


def test_long_observed_values_are_truncated():
    src = rds(f'  description = "{"x" * 500}"')
    r = one(src, custom("description", "equals", "y"))
    assert isinstance(r.evidence["observed_value"], str) and len(r.evidence["observed_value"]) <= 130


def test_evidence_keys_are_allow_listed_for_every_outcome():
    srcs = [rds("  publicly_accessible = true"), rds("  publicly_accessible = false"), rds(""),
            rds("  publicly_accessible = var.p"), rds("  count = var.c\n  publicly_accessible = true")]
    for src in srcs:
        for r in run(src, RDS):
            assert set(r.evidence) <= {"attribute", "observed_value"}


def test_no_source_text_or_secret_values_appear_in_any_result():
    src = (
        rds(f'  password            = "{FAKE_SECRET}"\n  publicly_accessible = true\n  username = "admin-fake-user"', "a")
        + rds(f'  count               = var.c\n  password            = "{FAKE_SECRET}-2"', "b")
        + rds(f'  for_each            = var.m\n  password            = "{FAKE_SECRET}-3"', "c")
        + rds('  publicly_accessible = var.public_flag_for_secret_db', "d")
    )
    results = run(src, RDS)
    assert [r.outcome for r in results] == ["FAIL", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE"]
    assert_no_source_or_secret(results, src, FAKE_SECRET, "admin-fake-user", "public_flag_for_secret_db")


def test_results_are_json_serialisable_records():
    for r in run(rds("  publicly_accessible = true"), RDS):
        json.dumps(asdict(r))
        assert r.outcome in {"PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE"}
        assert r.control_key == RDS
