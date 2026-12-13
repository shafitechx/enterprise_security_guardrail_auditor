"""secret_pattern evaluator (REQUIREMENTS §8.4) — Appendix A rows S1–S9 plus edge cases.

S10 (no leakage into results, API responses, database rows or logs) and the secret half of A14 are in
tests/integration/test_leakage.py. Tests run TF-GENERIC-SECRET from the seed data (§11.2) through
``run_control`` (registry → evaluator → global redaction pass).

Fixture secrets are fake only: the AWS documented example key, "hunter2-fake…" strings and a fake PEM body.
"""
from __future__ import annotations

import json
from dataclasses import asdict, replace

import pytest

from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.results import ControlSpec, ResultRecord, ScanContext
from app.engine.runner import run_control
from app.seed.data import SEED_CONTROLS

SECRET = "TF-GENERIC-SECRET"
SPEC = ControlSpec.from_mapping(next(c for c in SEED_CONTROLS if c["control_key"] == SECRET))
CAVEAT = "No configured pattern matched. This is not proof that the file contains no secrets."
EVIDENCE_KEYS = {"pattern_set", "line", "masked_value"}
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_MASKED = "AKIA****************"
MASK = "********"
PEM = ("-----BEGIN RSA PRIVATE KEY-----\n"
       "MIIEfakeFAKEfakeFAKEfakeFAKEnotARealKeyJustAFixture0123456789\n"
       "-----END RSA PRIVATE KEY-----")


def run(src: str, spec: ControlSpec = SPEC, source: str | None = None) -> list[ResultRecord]:
    return run_control(spec, normalize(parse_hcl(src)), ScanContext(filename="main.tf", source=src if source is None else source))


def fails(results) -> list[tuple[str, str, int]]:
    return [(r.evidence["pattern_set"], r.resource_address, r.evidence["line"]) for r in results if r.outcome == "FAIL"]


def assert_single_pass(results) -> None:
    assert len(results) == 1, results
    r = results[0]
    assert (r.resource_address, r.outcome, r.explanation, r.evidence, r.source_location) == (
        "main.tf", "PASS", CAVEAT, {}, None)


def res(body: str, rtype: str = "aws_db_instance", name: str = "db") -> str:
    return f'resource "{rtype}" "{name}" {{\n{body}\n}}\n'


def text_of(results) -> str:
    return json.dumps([asdict(r) for r in results])


# ----------------------------------------------------------------------------- Appendix A rows

def test_S1_aws_access_key_fails_with_first_four_characters_kept():
    results = run(res(f'  access_key = "{AWS_KEY}"', "aws_instance", "a"))
    assert len(results) == 1
    r = results[0]
    assert (r.outcome, r.resource_address, r.source_location) == ("FAIL", "main.tf:2", "2")
    assert r.evidence == {"pattern_set": "aws_access_key", "line": 2, "masked_value": AWS_MASKED}
    assert AWS_KEY not in text_of(results)


def test_S2_password_literal_fails_fully_masked():
    results = run(res('  password = "hunter2-fake"'))
    assert [(r.outcome, r.resource_address, r.evidence) for r in results] == [
        ("FAIL", "main.tf:2", {"pattern_set": "generic_password_assignment", "line": 2, "masked_value": MASK})]
    assert "hunter2-fake" not in text_of(results)


def test_S3_password_reference_does_not_match():
    assert_single_pass(run(res("  password = var.db_password")))


def test_S4_interpolated_password_does_not_match():
    assert_single_pass(run(res('  password = "${var.db_password}"')))


def test_S5_empty_password_does_not_match():
    assert_single_pass(run(res('  password = ""')))


def test_S6_fake_key_inside_hash_comment_fails():
    results = run(f'# old key: access_key = "{AWS_KEY}"\n' + res('  engine = "postgres"'))
    assert fails(results) == [("aws_access_key", "main.tf:1", 1)]


def test_S7_private_key_block_fails_once_at_begin_line():
    src = res(f"  user_data = <<EOT\n{PEM}\nEOT", "aws_instance", "a")
    results = run(src)
    assert fails(results) == [("private_key_block", "main.tf:3", 3)]
    assert results[0].evidence["masked_value"] == MASK
    assert "MIIEfake" not in text_of(results) and "BEGIN RSA" not in text_of(results)


def test_S8_two_matches_on_one_line_give_two_results_at_same_location():
    src = 'locals {\n  creds = { password = "hunter2-fake-a", access_key = "AKIAIOSFODNN7EXAMPLE" }\n}\n'
    results = run(src)
    assert [(r.outcome, r.resource_address, r.source_location, r.evidence["pattern_set"]) for r in results] == [
        ("FAIL", "main.tf:2", "2", "generic_password_assignment"), ("FAIL", "main.tf:2", "2", "aws_access_key")]


def test_S9_no_pattern_gives_one_file_level_pass_with_caveat():
    assert_single_pass(run(res('  engine   = "postgres"\n  username = "admin"')))


# ----------------------------------------------------------------------------- comments & lines

@pytest.mark.parametrize("comment", [f'// access_key = "{AWS_KEY}"', f'/* access_key = "{AWS_KEY}" */',
                                     f"/*\n  {AWS_KEY}\n*/"])
def test_secrets_in_other_comment_styles_fail(comment):
    results = run(comment + "\n" + res('  engine = "postgres"'))
    assert [r.evidence["pattern_set"] for r in results] == ["aws_access_key"]


def test_password_in_comment_fails():
    assert fails(run('# password = "hunter2-fake-comment"\n')) == [("generic_password_assignment", "main.tf:1", 1)]


def test_comment_only_file_without_secrets_passes():
    assert_single_pass(run("# nothing to see here\n"))


def test_matches_on_several_lines_are_ordered_by_line_then_position():
    src = (f'# {AWS_KEY}\n' + res('  password = "hunter2-fake-1"\n  engine = "x"') +
           f'# token = "hunter2-fake-2" {AWS_KEY}\n')
    assert fails(run(src)) == [("aws_access_key", "main.tf:1", 1),
                               ("generic_password_assignment", "main.tf:3", 3),
                               ("generic_password_assignment", "main.tf:6", 6), ("aws_access_key", "main.tf:6", 6)]


def test_same_pattern_twice_on_one_line_gives_two_results():
    src = f'# {AWS_KEY} and ASIAIOSFODNN7EXAMPLE\n'
    results = run(src)
    assert [(r.evidence["masked_value"], r.resource_address) for r in results] == [
        (AWS_MASKED, "main.tf:1"), ("ASIA****************", "main.tf:1")]


def test_same_value_matched_by_two_sets_gives_two_results():
    """password = "<AWS key>" is both an AWS key and a password assignment; the pattern set distinguishes them."""
    results = run(res(f'  password = "{AWS_KEY}"'))
    assert sorted((r.evidence["pattern_set"], r.evidence["masked_value"]) for r in results) == [
        ("aws_access_key", AWS_MASKED), ("generic_password_assignment", MASK)]


def test_crlf_line_endings_keep_line_numbers():
    lf = res('  engine = "x"\n  password = "hunter2-fake"')
    assert fails(run(lf, source=lf.replace("\n", "\r\n"))) == [("generic_password_assignment", "main.tf:3", 3)]


def test_secret_in_count_zero_resource_still_fails():
    """D19: the raw source is scanned; a resource that is not created still leaks its literal."""
    assert len(fails(run(res('  count = 0\n  password = "hunter2-fake"')))) == 1


def test_file_scope_ignores_resource_existence():
    assert_single_pass(run(res('  for_each = var.dbs\n  engine = "x"')))


# ----------------------------------------------------------------------------- generic_password_assignment

@pytest.mark.parametrize("line", [
    'passwd = "hunter2-fake"', 'secret = "hunter2-fake"', 'token = "hunter2-fake"', 'api_key = "hunter2-fake"',
    'apikey = "hunter2-fake"', 'db_password = "hunter2-fake"', 'master_password = "hunter2-fake"',
    'PASSWORD = "hunter2-fake"', 'Api_Key = "hunter2-fake"', 'password="hunter2-fake"',
    'password = "pa$$w0rd-fake"',          # D72: "$" alone is not interpolation
    'password = "a\\"b-fake"',             # escaped quote inside the literal
    'password = " "',                      # D73: non-empty (whitespace) literal
    'password = "%{ if true }x%{ endif }"',  # D72: only "${" excludes (§8.4)
])
def test_generic_assignment_matches(line):
    results = run(res(f"  {line}"))
    assert fails(results) == [("generic_password_assignment", "main.tf:2", 2)], line
    assert results[0].evidence["masked_value"] == MASK


@pytest.mark.parametrize("line", [
    'locals_obj = { "password" = "hunter2-fake" }', 'locals_obj = { password : "hunter2-fake" }',
    'locals_obj = { "password" : "hunter2-fake" }',
])
def test_object_attribute_forms_match(line):
    """D71: HCL object attributes may use a quoted name and ":" as the assignment."""
    assert len(fails(run(f"locals {{\n  {line}\n}}\n"))) == 1


@pytest.mark.parametrize("line", [
    "password = local.db_password", "password = data.aws_ssm_parameter.p.value",
    "password = random_password.db.result", 'password = "${random_password.db.result}"',
    'password = "prefix-${var.suffix}"', 'password = ""', 'password_hash = "hunter2-fake"',
    'username = "hunter2-fake"', 'description = "password rotation"', 'secrets_arn = "arn:aws:x"',
    'access_key = "not-an-aws-key"',
])
def test_generic_assignment_non_matches(line):
    assert_single_pass(run(res(f"  {line}")))


# ----------------------------------------------------------------------------- aws_access_key & private keys

@pytest.mark.parametrize(("value", "expected"), [
    (AWS_KEY, [AWS_MASKED]), ("ASIAIOSFODNN7EXAMPLE", ["ASIA****************"]),
    ("akiaiosfodnn7example", []), ("XAKIAIOSFODNN7EXAMPLE", []), ("AKIAIOSFODNN7EXAMPLE1", []),
    ("AKIAIOSFODNN7EXAMP", []), ("AKIDIOSFODNN7EXAMPLE", []),
])
def test_aws_access_key_shapes(value, expected):
    results = run(f"# {value}\n")
    assert [r.evidence["masked_value"] for r in results if r.outcome == "FAIL"] == expected


@pytest.mark.parametrize(("header", "matches"), [
    ("-----BEGIN PRIVATE KEY-----", True), ("-----BEGIN RSA PRIVATE KEY-----", True),
    ("-----BEGIN EC PRIVATE KEY-----", True), ("-----BEGIN DSA PRIVATE KEY-----", True),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", True), ("-----BEGIN ENCRYPTED PRIVATE KEY-----", True),
    ("-----BEGIN PUBLIC KEY-----", False), ("-----BEGIN CERTIFICATE-----", False),
    ("-----END RSA PRIVATE KEY-----", False),
])
def test_private_key_headers(header, matches):
    results = run(f"# {header}\n")
    assert [r.evidence["pattern_set"] for r in results if r.outcome == "FAIL"] == (
        ["private_key_block"] if matches else [])


# ----------------------------------------------------------------------------- configuration

def test_only_configured_pattern_sets_run():
    src = f'# {AWS_KEY}\n' + res('  password = "hunter2-fake"')
    only_aws = replace(SPEC, parameters={"pattern_sets": ["aws_access_key"]})
    assert [r.evidence["pattern_set"] for r in run(src, only_aws)] == ["aws_access_key"]
    only_pw = replace(SPEC, parameters={"pattern_sets": ["generic_password_assignment"]})
    assert [r.evidence["pattern_set"] for r in run(src, only_pw)] == ["generic_password_assignment"]


def test_user_supplied_regex_is_rejected():
    from app.engine.registry import InvalidParameters
    bad = replace(SPEC, parameters={"pattern_sets": ["aws_access_key"], "regex": "(a+)+$"})
    with pytest.raises(InvalidParameters):
        run("# x\n", bad)


# ----------------------------------------------------------------------------- evidence & leakage

def test_evidence_keys_and_explanations_never_carry_values_or_lines():
    secrets = [AWS_KEY, "hunter2-fake-pw", "hunter2-fake-tok", "MIIEfakeFAKE"]
    src = (f'# legacy {AWS_KEY}\n' + res('  password = "hunter2-fake-pw"\n  engine = "postgres-fake-engine"') +
           f'locals {{\n  t = {{ token = "hunter2-fake-tok" }}\n  k = <<EOT\n{PEM}\nEOT\n}}\n')
    results = run(src)
    assert [r.outcome for r in results] == ["FAIL"] * 4
    text = text_of(results)
    for r in results:
        assert set(r.evidence) == EVIDENCE_KEYS
        assert r.evidence["masked_value"] in (AWS_MASKED, MASK)
    for s in secrets:
        assert s not in text
    for line in src.splitlines():
        line = line.strip()
        if len(line) >= 12:
            assert line not in text, line


def test_results_are_json_serialisable_records_with_control_key():
    for r in run(res('  password = "hunter2-fake"')) + run("# none\n"):
        json.dumps(asdict(r))
        assert r.control_key == SECRET
