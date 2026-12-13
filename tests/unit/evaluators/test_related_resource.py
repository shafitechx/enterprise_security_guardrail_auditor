"""related_resource evaluator (REQUIREMENTS §8.5, §7.3–§7.5, §9) — Appendix A rows B1–B23 plus edge cases.

Tests use the three seeded S3 controls (§11.2) and run through ``run_control`` (registry → existence guard on
anchors → evaluator → global redaction pass):

* TF-AWS-S3-PUBLIC-BLOCK   companion aws_s3_bucket_public_access_block, all_true (4 flags), on_missing FAIL
* TF-AWS-S3-PUBLIC-ACL     inline acl + companion aws_s3_bucket_acl, value_in_fails, on_missing PASS
* TF-AWS-S3-ENCRYPT-INTENT inline block + companion aws_s3_bucket_server_side_encryption_configuration,
                           present, on_missing FAIL
"""
from __future__ import annotations

import json
from dataclasses import asdict

import pytest

from app.engine.aggregation import aggregate_outcome
from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.results import ControlSpec, ResultRecord, ScanContext
from app.engine.runner import run_control
from app.seed.data import SEED_CONTROLS

SEEDS = {c["control_key"]: c for c in SEED_CONTROLS}
BLOCK, ACL, ENC = "TF-AWS-S3-PUBLIC-BLOCK", "TF-AWS-S3-PUBLIC-ACL", "TF-AWS-S3-ENCRYPT-INTENT"
PAB = "aws_s3_bucket_public_access_block"
FLAGS = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
UNRESOLVED_MSG = f"unresolved companion of type {PAB} may apply"
DECL_KEYS = {"source", "kind", "attribute", "outcome", "observed_value"}
FAKE_SECRET = "hunter2-fake-s3-secret"


def run(src: str, control: str) -> list[ResultRecord]:
    return run_control(ControlSpec.from_mapping(SEEDS[control]), normalize(parse_hcl(src)),
                       ScanContext(filename="main.tf", source=src))


def outcomes(src: str, control: str) -> dict[str, str]:
    results = run(src, control)
    addresses = [r.resource_address for r in results]
    assert len(addresses) == len(set(addresses)), "an anchor was evaluated more than once"
    return {r.resource_address: r.outcome for r in results}


def one(src: str, control: str) -> ResultRecord:
    results = run(src, control)
    assert len(results) == 1, results
    return results[0]


def bucket(name: str = "b", bucket_expr: str | None = None, body: str = "") -> str:
    lines = [] if bucket_expr is None else [f"  bucket = {bucket_expr}"]
    if body:
        lines.append(body)
    return f'resource "aws_s3_bucket" "{name}" {{\n' + "\n".join(lines) + "\n}\n"


def pab(name: str = "b", bucket_expr: str = "aws_s3_bucket.b.id", head: str = "", **flags: str) -> str:
    values = {f: "true" for f in FLAGS}
    values.update(flags)
    body = "".join(f"  {k} = {v}\n" for k, v in values.items() if v is not None)
    return f'resource "{PAB}" "{name}" {{\n{head}  bucket = {bucket_expr}\n{body}}}\n'


def acl(name: str = "b", bucket_expr: str = "aws_s3_bucket.b.id", body: str = '  acl = "private"', head: str = "") -> str:
    return f'resource "aws_s3_bucket_acl" "{name}" {{\n{head}  bucket = {bucket_expr}\n{body}\n}}\n'


def sse(name: str = "b", bucket_expr: str = "aws_s3_bucket.b.id") -> str:
    return (f'resource "aws_s3_bucket_server_side_encryption_configuration" "{name}" {{\n  bucket = {bucket_expr}\n'
            '  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = "AES256"\n    }\n  }\n}\n')


def text_of(results) -> str:
    return json.dumps([asdict(r) for r in results])


# ----------------------------------------------------------------------------- Appendix A rows: PUBLIC-BLOCK

def test_B1_bucket_without_public_access_block_fails_on_missing():
    r = one(bucket(bucket_expr='"my-b"'), BLOCK)
    assert (r.resource_address, r.outcome) == ("aws_s3_bucket.b", "FAIL")
    assert "on_missing = FAIL" in r.explanation
    assert r.evidence == {"anchor": "aws_s3_bucket.b", "declarations": []}


def test_B2_companion_via_id_reference_all_flags_true_passes():
    r = one(bucket(bucket_expr='"my-b"') + pab(), BLOCK)
    assert r.outcome == "PASS"
    assert r.evidence["declarations"] == [
        {"source": f"{PAB}.b", "kind": "all_true", "attribute": None, "outcome": "PASS", "observed_value": True}]


def test_B3_companion_via_bucket_reference_with_one_false_flag_fails():
    r = one(bucket(bucket_expr='"my-b"') + pab(bucket_expr="aws_s3_bucket.b.bucket", block_public_policy="false"), BLOCK)
    assert r.outcome == "FAIL"
    assert r.evidence["declarations"] == [{"source": f"{PAB}.b", "kind": "all_true", "attribute": "block_public_policy",
                                           "outcome": "FAIL", "observed_value": False}]


def test_B4_companion_with_one_flag_omitted_fails():
    r = one(bucket() + pab(restrict_public_buckets=None), BLOCK)
    assert r.outcome == "FAIL" and "missing" in r.explanation
    decl = r.evidence["declarations"][0]
    assert (decl["attribute"], decl["observed_value"]) == ("restrict_public_buckets", None)


def test_B5_one_flag_unresolved_is_inconclusive():
    r = one(bucket() + pab(ignore_public_acls="var.x"), BLOCK)
    assert r.outcome == "INCONCLUSIVE" and "unresolved" in r.explanation


def test_B6_companion_matched_by_identical_literal_name_passes():
    assert one(bucket(bucket_expr='"my-b"') + pab(bucket_expr='"my-b"'), BLOCK).outcome == "PASS"


def test_B7_two_companions_matching_one_bucket_are_conflicting():
    r = one(bucket(bucket_expr='"my-b"') + pab("p1") + pab("p2", bucket_expr='"my-b"'), BLOCK)
    assert r.outcome == "INCONCLUSIVE" and "conflicting configuration" in r.explanation


def test_B8_unresolved_companion_makes_bucket_without_companion_inconclusive():
    r = one(bucket("x", '"bucket-x"') + pab("p", bucket_expr="var.name"), BLOCK)
    assert (r.resource_address, r.outcome, r.explanation) == ("aws_s3_bucket.x", "INCONCLUSIVE", UNRESOLVED_MSG)


def test_B9_unresolved_companion_does_not_override_fail():
    src = (bucket("x", '"bucket-x"') + bucket("y", '"bucket-y"') + pab("p", bucket_expr="var.name") +
           pab("py", bucket_expr="aws_s3_bucket.y.id", block_public_acls="false"))
    assert outcomes(src, BLOCK) == {"aws_s3_bucket.x": "INCONCLUSIVE", "aws_s3_bucket.y": "FAIL"}


def test_B10_interpolated_bucket_name_without_companions_fails_on_missing():
    r = one(bucket(bucket_expr='"${var.env}-logs"'), BLOCK)
    assert r.outcome == "FAIL" and "on_missing" in r.explanation


def test_B11_interpolated_bucket_with_orphan_literal_companion_is_inconclusive():
    r = one(bucket(bucket_expr='"${var.env}-logs"') + pab("p", bucket_expr='"prod-logs"'), BLOCK)
    assert r.outcome == "INCONCLUSIVE"
    assert r.explanation == "companion with literal name may belong to this bucket"


def test_B12_companion_referencing_bucket_not_in_file_is_ignored():
    src = bucket(bucket_expr='"my-b"') + pab("p", bucket_expr="aws_s3_bucket.other.id")
    r = one(src, BLOCK)
    assert (r.resource_address, r.outcome) == ("aws_s3_bucket.b", "FAIL")  # its own rule: on_missing FAIL
    assert r.evidence["declarations"] == []


def test_B13_companion_with_conditional_count_matched_to_bucket_is_inconclusive():
    r = one(bucket() + pab(head="  count = var.x ? 1 : 0\n"), BLOCK)
    assert r.outcome == "INCONCLUSIVE" and "existence" in r.explanation


def test_B14_only_a_companion_and_no_bucket_is_not_applicable():
    results = run(pab(), BLOCK)
    assert results == []
    assert aggregate_outcome([]) == "NOT_APPLICABLE"


# ----------------------------------------------------------------------------- Appendix A rows: PUBLIC-ACL

def test_B15_inline_public_read_acl_fails():
    r = one(bucket(body='  acl = "public-read"'), ACL)
    assert r.outcome == "FAIL"
    assert r.evidence["declarations"] == [{"source": "inline", "kind": "value_in_fails", "attribute": "acl",
                                           "outcome": "FAIL", "observed_value": "public-read"}]


def test_B16_no_inline_acl_and_no_companion_passes_on_missing():
    r = one(bucket(bucket_expr='"my-b"'), ACL)
    assert r.outcome == "PASS" and "on_missing = PASS" in r.explanation


def test_B17_private_acl_companion_passes():
    r = one(bucket() + acl(), ACL)
    assert r.outcome == "PASS"
    assert r.evidence["declarations"] == [{"source": "aws_s3_bucket_acl.b", "kind": "value_in_fails",
                                           "attribute": "acl", "outcome": "PASS", "observed_value": None}]


def test_B18_companion_with_access_control_policy_and_no_acl_is_inconclusive():
    body = '  access_control_policy {\n    owner {\n      id = "x"\n    }\n  }'
    r = one(bucket() + acl(body=body), ACL)
    assert r.outcome == "INCONCLUSIVE" and "acl is missing" in r.explanation


def test_B19_inline_private_plus_public_read_write_companion_fails():
    r = one(bucket(body='  acl = "private"') + acl(body='  acl = "public-read-write"'), ACL)
    assert r.outcome == "FAIL"
    assert [(d["source"], d["outcome"]) for d in r.evidence["declarations"]] == [
        ("inline", "PASS"), ("aws_s3_bucket_acl.b", "FAIL")]


# ----------------------------------------------------------------------------- Appendix A rows: ENCRYPT-INTENT

def test_B20_inline_encryption_block_passes():
    r = one(bucket(body="  server_side_encryption_configuration {}"), ENC)
    assert r.outcome == "PASS"
    assert r.evidence["declarations"] == [{"source": "inline", "kind": "present",
                                           "attribute": "server_side_encryption_configuration", "outcome": "PASS",
                                           "observed_value": None}]


def test_B21_separate_encryption_companion_passes():
    assert one(bucket() + sse(), ENC).outcome == "PASS"


def test_B22_no_encryption_declared_fails_on_missing():
    r = one(bucket(bucket_expr='"my-b"'), ENC)
    assert r.outcome == "FAIL" and "on_missing = FAIL" in r.explanation


# ----------------------------------------------------------------------------- Appendix A row: aggregation

def test_B23_three_buckets_two_failing_give_two_fail_results_and_aggregate_fail():
    """Engine part of B23. Each FAIL result gets exactly one Finding (invariant, test_scan_persistence) → two
    findings; the 'counted once in score' part is risk scoring (§10), tested with the Phase 5 scorer (D87)."""
    src = (bucket("a", body='  acl = "public-read"') + bucket("b", body='  acl = "private"') +
           bucket("c", body='  acl = "public-read-write"'))
    results = run(src, ACL)
    assert [(r.resource_address, r.outcome) for r in results] == [
        ("aws_s3_bucket.a", "FAIL"), ("aws_s3_bucket.b", "PASS"), ("aws_s3_bucket.c", "FAIL")]
    assert sum(r.outcome == "FAIL" for r in results) == 2
    assert aggregate_outcome([r.outcome for r in results]) == "FAIL"


# ----------------------------------------------------------------------------- each anchor exactly once

@pytest.mark.parametrize("control", [BLOCK, ACL, ENC])
def test_each_anchor_evaluated_exactly_once_and_companions_never_produce_results(control):
    src = (bucket("a", '"bucket-a"') + bucket("b", '"bucket-b"') + bucket("c") +
           pab("a1", "aws_s3_bucket.a.id") + pab("a2", '"bucket-a"') + pab("o", '"outside"') +
           acl("a", "aws_s3_bucket.a.id") + acl("b", '"bucket-b"') + acl("z", "aws_s3_bucket.zzz.id") +
           sse("a", "aws_s3_bucket.a.bucket") + sse("c", "aws_s3_bucket.c.id"))
    results = run(src, control)
    assert sorted(r.resource_address for r in results) == ["aws_s3_bucket.a", "aws_s3_bucket.b", "aws_s3_bucket.c"]


# ----------------------------------------------------------------------------- missing companion vs missing attribute

def test_missing_companion_and_missing_attribute_are_distinct_for_acl():
    no_companion = one(bucket(), ACL)
    no_attribute = one(bucket() + acl(body='  expected_bucket_owner = "123"'), ACL)
    assert (no_companion.outcome, no_attribute.outcome) == ("PASS", "INCONCLUSIVE")
    assert "on_missing" in no_companion.explanation and "on_missing" not in no_attribute.explanation
    assert no_companion.evidence["declarations"] == []
    assert no_attribute.evidence["declarations"][0]["outcome"] == "INCONCLUSIVE"


def test_missing_companion_and_missing_flags_are_distinct_for_public_block():
    no_companion = one(bucket(), BLOCK)
    all_flags_missing = one(bucket() + pab(**{f: None for f in FLAGS}), BLOCK)
    assert (no_companion.outcome, all_flags_missing.outcome) == ("FAIL", "FAIL")
    assert "on_missing" in no_companion.explanation
    assert "on_missing" not in all_flags_missing.explanation and "missing" in all_flags_missing.explanation
    assert all_flags_missing.evidence["declarations"][0]["source"] == f"{PAB}.b"


# ----------------------------------------------------------------------------- check kinds

@pytest.mark.parametrize(("acl_expr", "expected"), [
    ('"public-read"', "FAIL"), ('"public-read-write"', "FAIL"), ('"private"', "PASS"),
    ('"authenticated-read"', "PASS"), ('"Public-Read"', "PASS"),  # exact match, no case folding (D14)
    ("var.acl", "INCONCLUSIVE"), ("null", "INCONCLUSIVE"), ("1", "INCONCLUSIVE"), ("true", "INCONCLUSIVE"),
    ('"${var.acl}"', "INCONCLUSIVE"),
])
def test_value_in_fails_inline_and_companion(acl_expr, expected):
    assert one(bucket(body=f"  acl = {acl_expr}"), ACL).outcome == expected
    assert one(bucket() + acl(body=f"  acl = {acl_expr}"), ACL).outcome == expected


@pytest.mark.parametrize(("flags", "expected"), [
    ({"block_public_acls": '"true"'}, "INCONCLUSIVE"),       # string is not literal true (D14)
    ({"block_public_acls": "null"}, "INCONCLUSIVE"),
    ({"block_public_acls": "false", "ignore_public_acls": "var.x"}, "FAIL"),  # FAIL dominates within companion
    ({"block_public_acls": None, "ignore_public_acls": "var.x"}, "FAIL"),
    ({"block_public_acls": "1"}, "INCONCLUSIVE"),
])
def test_all_true_flag_values(flags, expected):
    assert one(bucket() + pab(**flags), BLOCK).outcome == expected


def test_present_with_dynamic_encryption_block_is_inconclusive():
    body = '  dynamic "server_side_encryption_configuration" {\n    for_each = var.sse\n    content {}\n  }'
    assert one(bucket(body=body), ENC).outcome == "INCONCLUSIVE"


def test_present_with_two_companions_is_conflicting():
    r = one(bucket() + sse("s1") + sse("s2"), ENC)
    assert r.outcome == "INCONCLUSIVE" and "conflicting configuration" in r.explanation


def test_present_inline_and_companion_both_pass():
    assert one(bucket(body="  server_side_encryption_configuration {}") + sse(), ENC).outcome == "PASS"


# ----------------------------------------------------------------------------- matching rules

@pytest.mark.parametrize("ref", ["aws_s3_bucket.b.id", "aws_s3_bucket.b.bucket"])
def test_id_and_bucket_references_match(ref):
    assert one(bucket() + acl(bucket_expr=ref, body='  acl = "public-read"'), ACL).outcome == "FAIL"


@pytest.mark.parametrize("expr", [
    "aws_s3_bucket.b.arn",            # D80: reference to an in-file bucket through another attribute
    '"${aws_s3_bucket.b.id}"',        # interpolated string, not an exact reference
    "local.bucket_id", "module.m.bucket_id", "data.aws_s3_bucket.x.id", "null",
])
def test_non_matching_companion_references_are_unresolved(expr):
    r = one(bucket(bucket_expr='"my-b"') + pab("p", bucket_expr=expr), BLOCK)
    assert (r.outcome, r.explanation) == ("INCONCLUSIVE", UNRESOLVED_MSG)


def test_companion_without_bucket_attribute_is_unresolved():
    src = bucket(bucket_expr='"my-b"') + f'resource "{PAB}" "p" {{\n  block_public_acls = true\n}}\n'
    assert one(src, BLOCK).explanation == UNRESOLVED_MSG


def test_unresolved_companion_turns_pass_into_inconclusive_but_keeps_inline_fail():
    src = (bucket("a", body='  acl = "public-read"') + bucket("b") + acl("b") + acl("u", bucket_expr="var.n"))
    assert outcomes(src, ACL) == {"aws_s3_bucket.a": "FAIL", "aws_s3_bucket.b": "INCONCLUSIVE"}


def test_unresolved_companion_of_another_controls_type_is_irrelevant():
    src = bucket(bucket_expr='"my-b"') + acl("u", bucket_expr="var.n")
    assert one(src, BLOCK).outcome == "FAIL"   # aws_s3_bucket_acl is not a PUBLIC-BLOCK companion
    assert one(src, ENC).outcome == "FAIL"


def test_literal_companion_matching_no_anchor_is_ignored_when_all_anchors_are_literal():
    src = bucket("a", '"bucket-a"') + bucket("b", '"bucket-b"') + pab("o", bucket_expr='"outside"') + pab("a", "aws_s3_bucket.a.id")
    assert outcomes(src, BLOCK) == {"aws_s3_bucket.a": "PASS", "aws_s3_bucket.b": "FAIL"}


@pytest.mark.parametrize("body", ["", '  bucket_prefix = "logs-"', "  bucket = var.name"])
def test_nameless_anchor_with_orphan_literal_is_inconclusive(body):
    src = f'resource "aws_s3_bucket" "n" {{\n{body}\n}}\n' + pab("o", bucket_expr='"somewhere"')
    assert one(src, BLOCK).outcome == "INCONCLUSIVE"


def test_orphan_literal_only_affects_nameless_anchors():
    src = bucket("lit", '"bucket-lit"') + bucket("n", '"${var.env}-x"') + pab("o", bucket_expr='"somewhere"')
    assert outcomes(src, BLOCK) == {"aws_s3_bucket.lit": "FAIL", "aws_s3_bucket.n": "INCONCLUSIVE"}


def test_nameless_anchor_matched_by_reference_without_orphan_is_evaluated_normally():
    assert one(bucket(bucket_expr="var.name") + pab(), BLOCK).outcome == "PASS"


def test_nameless_anchor_with_declared_fail_stays_fail_despite_orphan():
    """D79: the orphan literal is treated like an unresolved companion: a declared FAIL keeps FAIL precedence."""
    src = bucket(bucket_expr="var.name", body='  acl = "public-read"') + acl("o", bucket_expr='"somewhere"')
    assert one(src, ACL).outcome == "FAIL"


def test_literal_name_matching_two_anchors_is_ambiguous():
    """D81: a literal companion matching two anchors cannot be associated safely."""
    src = bucket("a", '"same"') + bucket("b", '"same"') + pab("p", bucket_expr='"same"')
    results = run(src, BLOCK)
    assert {r.outcome for r in results} == {"INCONCLUSIVE"} and len(results) == 2


# ----------------------------------------------------------------------------- existence

def test_for_each_companion_that_cannot_be_matched_is_an_unresolved_companion():
    src = bucket(bucket_expr='"my-b"') + pab("p", bucket_expr="each.value", head="  for_each = var.buckets\n")
    assert one(src, BLOCK).explanation == UNRESOLVED_MSG


def test_unknown_existence_companion_matched_to_failing_anchor_keeps_fail():
    src = bucket(body='  acl = "public-read"') + acl(head="  count = var.on ? 1 : 0\n")
    assert one(src, ACL).outcome == "FAIL"


def test_unknown_existence_companion_matched_by_literal_is_inconclusive():
    src = bucket(bucket_expr='"my-b"') + pab(bucket_expr='"my-b"', head="  count = var.on ? 1 : 0\n")
    assert one(src, BLOCK).outcome == "INCONCLUSIVE"


def test_unknown_existence_companion_beside_a_confirmed_one_is_conflicting():
    """D82: every companion matched to the anchor counts towards 'more than one'."""
    src = bucket() + pab("p1") + pab("p2", head="  count = var.on ? 1 : 0\n", block_public_acls="false")
    r = one(src, BLOCK)
    assert r.outcome == "INCONCLUSIVE" and "conflicting configuration" in r.explanation


def test_literal_count_one_companion_is_confirmed():
    assert one(bucket() + pab(head="  count = 1\n"), BLOCK).outcome == "PASS"


def test_anchor_with_for_each_is_inconclusive_once():
    src = bucket(body="  for_each = var.names") + pab()
    r = one(src, BLOCK)
    assert (r.resource_address, r.outcome) == ("aws_s3_bucket.b", "INCONCLUSIVE") and "for_each" in r.explanation


def test_anchor_with_count_zero_is_excluded_and_its_companion_ignored():
    assert run(bucket(body="  count = 0") + pab(), BLOCK) == []


# ----------------------------------------------------------------------------- evidence & leakage

def test_evidence_is_allow_listed_and_observed_values_come_only_from_configuration():
    srcs = [(bucket(body=f'  acl = "{FAKE_SECRET}"'), ACL), (bucket() + acl(body=f'  acl = "{FAKE_SECRET}"'), ACL),
            (bucket() + pab(block_public_acls=f'"{FAKE_SECRET}"'), BLOCK), (bucket() + sse(), ENC),
            (bucket() + pab("p", bucket_expr="var.n"), BLOCK)]
    for src, control in srcs:
        for r in run(src, control):
            assert set(r.evidence) == {"anchor", "declarations"}
            for d in r.evidence["declarations"]:
                assert set(d) == DECL_KEYS
                assert d["observed_value"] in (None, True, False, "public-read", "public-read-write")
            assert FAKE_SECRET not in text_of([r])


def test_no_source_text_or_secret_values_appear_in_any_result():
    src = (bucket("a", f'"{FAKE_SECRET}-bucket"', body=f'  acl = "public-read"\n  tags = {{ Owner = "{FAKE_SECRET}" }}') +
           bucket("b", '"plain-bucket-b"') +
           acl("b", '"plain-bucket-b"', body=f'  acl = "{FAKE_SECRET}-acl"') +
           pab("u", bucket_expr=f'"${{var.{FAKE_SECRET.replace("-", "_")}}}"'))
    results = run(src, ACL) + run(src, BLOCK) + run(src, ENC)
    assert {r.resource_address for r in results} == {"aws_s3_bucket.a", "aws_s3_bucket.b"}
    text = text_of(results)
    assert FAKE_SECRET not in text and "hunter2" not in text
    for line in src.splitlines():
        line = line.strip()
        if len(line) >= 12:
            assert line not in text, line


@pytest.mark.parametrize("control", [BLOCK, ACL, ENC])
def test_results_are_json_serialisable_records_with_control_key(control):
    for r in run(bucket() + pab() + acl() + sse(), control):
        json.dumps(asdict(r))
        assert r.control_key == control
