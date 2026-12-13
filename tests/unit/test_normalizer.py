"""Normaliser contract: every Phase 0 spike sample → expected normalised model (REQUIREMENTS §7.2–§7.3).

Samples are copies of spikes/inputs/*.tf in tests/fixtures/parser_contract/. The expected values below are
the shapes recorded in spikes/README.md translated through the documented normalisation rules.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import pickle
from pathlib import Path

import pytest

from app.engine.normalizer import (
    Block,
    DynamicBlock,
    JsonEncoded,
    NormalizedDocument,
    Resource,
    Unresolved,
    normalize,
    normalize_value,
)
from app.engine.parser import ParseFailure, parse_hcl

SAMPLES = Path(__file__).resolve().parents[1] / "fixtures" / "parser_contract"
FAKE_SECRET = "SuperSecretFakeValue123"

REF = Unresolved("reference")
INTERP = Unresolved("interpolation")
EXPR = Unresolved("expression")


def load(name: str) -> NormalizedDocument:
    return normalize(parse_hcl((SAMPLES / name).read_text(encoding="utf-8")))


def by_address(doc: NormalizedDocument) -> dict[str, Resource]:
    out = {r.address: r for r in doc.resources}
    assert len(out) == len(doc.resources)
    return out


def norm(src: str) -> NormalizedDocument:
    return normalize(parse_hcl(src))


# ------------------------------------------------------------------ every spike sample (contract)

def test_sample_01_nested_ingress_blocks():
    r = by_address(load("01_nested_ingress.tf"))["aws_security_group.web"]
    assert (r.type, r.name, r.line, r.existence, r.existence_reason) == ("aws_security_group", "web", 1, "yes", None)
    ingress = r.attributes["ingress"]
    assert all(isinstance(b, Block) for b in ingress) and len(ingress) == 2
    assert ingress[0] == {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    assert ingress[1] == {"from_port": 443, "to_port": 443, "protocol": "TCP", "ipv6_cidr_blocks": ["::/0"],
                          "security_groups": [Unresolved("reference", ref=("aws_security_group", "lb", "id"))]}
    assert r.attributes["egress"] == [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]
    assert r.attributes["name"] == "web"


def test_sample_02_list_attribute_mixed_literal_and_reference():
    r = by_address(load("02_list_attribute.tf"))["aws_security_group.lists"]
    assert r.attributes["ingress"][0]["cidr_blocks"] == ["10.0.0.0/8", "0.0.0.0/0", REF]
    assert r.attributes["tags_list"] == []


def test_sample_03_var_local_data_module_references_and_interpolation():
    a = by_address(load("03_var_reference.tf"))["aws_db_instance.db"].attributes
    assert a == {"publicly_accessible": REF, "password": REF, "interp_password": INTERP, "mixed": INTERP,
                 "local_ref": REF, "data_ref": REF, "module_ref": REF}
    assert all(v.ref is None for v in a.values())  # var/local/data/module are never resource refs


def test_sample_04_resource_references_and_literal_names():
    rs = by_address(load("04_resource_reference.tf"))
    assert rs["aws_s3_bucket.x"].attributes == {"bucket": "my-literal-bucket"}
    pab = rs["aws_s3_bucket_public_access_block.x"].attributes
    assert pab["bucket"] == Unresolved("reference", ref=("aws_s3_bucket", "x", "id"))
    assert [pab[k] for k in ("block_public_acls", "ignore_public_acls", "block_public_policy",
                             "restrict_public_buckets")] == [True] * 4
    assert rs["aws_s3_bucket_acl.x"].attributes == {
        "bucket": Unresolved("reference", ref=("aws_s3_bucket", "x", "bucket")), "acl": "private"}
    assert rs["aws_s3_bucket_acl.literal"].attributes == {"bucket": "my-literal-bucket", "acl": "public-read"}
    assert [rs[a].line for a in rs] == [1, 4, 11, 15]


def test_sample_05_jsonencode_forms():
    rs = by_address(load("05_jsonencode.tf"))
    doc = lambda addr: rs[addr].attributes["policy"].document  # noqa: E731

    assert isinstance(rs["aws_iam_policy.je_object"].attributes["policy"], JsonEncoded)
    assert doc("aws_iam_policy.je_object") == {
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert doc("aws_iam_policy.je_list_action")["Statement"] == [
        {"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}]
    assert doc("aws_iam_policy.je_single_statement")["Statement"] == {"Effect": "Allow", "Action": "*", "Resource": "*"}
    assert doc("aws_iam_policy.je_with_var")["Statement"][0]["Resource"] == REF
    assert doc("aws_iam_policy.je_quoted_keys") == {
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert doc("aws_iam_policy.je_for_expr")["Statement"] == EXPR
    assert rs["aws_iam_policy.json_string"].attributes["policy"] == (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')
    assert json.loads(rs["aws_iam_policy.json_string"].attributes["policy"])["Statement"][0]["Action"] == "*"
    assert rs["aws_iam_policy.data_doc"].attributes["policy"] == REF
    assert rs["aws_iam_policy.file_fn"].attributes["policy"] == EXPR


def test_sample_06_heredocs():
    rs = by_address(load("06_heredoc.tf"))
    plain = rs["aws_iam_policy.heredoc_plain"].attributes["policy"]
    assert isinstance(plain, str) and json.loads(plain)["Statement"][0]["Effect"] == "Allow"
    indented = rs["aws_iam_policy.heredoc_indented"].attributes["policy"]
    assert indented.startswith("{\n  \"Version\"")  # <<- indentation trimmed
    assert json.loads(indented)["Statement"][0]["Effect"] == "Deny"
    assert rs["aws_iam_policy.heredoc_interp"].attributes["policy"] == INTERP


def test_sample_07_dynamic_block():
    r = by_address(load("07_dynamic.tf"))["aws_security_group.dyn"]
    assert r.attributes["__dynamic__"] == [DynamicBlock("ingress")]
    assert "ingress" not in r.attributes and "dynamic" not in r.attributes


def test_sample_08_literal_and_conditional_count():
    doc = load("08_count.tf")
    rs = by_address(doc)
    assert doc.excluded_addresses == ("aws_db_instance.zero",)  # literal count = 0 → not created
    assert "aws_db_instance.zero" not in rs
    assert (rs["aws_db_instance.one"].existence, rs["aws_db_instance.one"].existence_reason) == ("yes", None)
    assert (rs["aws_db_instance.cond"].existence, rs["aws_db_instance.cond"].existence_reason) == (
        "unknown", "count_non_literal")
    assert rs["aws_db_instance.quoted_count"].existence == "unknown"  # D12: quoted "1" is not a literal int
    assert all("count" not in r.attributes for r in rs.values())


def test_sample_09_for_each_always_unknown():
    rs = by_address(load("09_for_each.tf"))
    assert {a: (r.existence, r.existence_reason) for a, r in rs.items()} == {
        "aws_db_instance.fe_set": ("unknown", "for_each"),
        "aws_db_instance.fe_var": ("unknown", "for_each"),
        "aws_db_instance.fe_map": ("unknown", "for_each"),
    }
    assert all("for_each" not in r.attributes for r in rs.values())


def test_sample_10_lines_from_parser_metadata():
    rs = by_address(load("10_meta.tf"))
    assert rs["aws_ebs_volume.first"].line == 3
    assert rs["aws_ebs_volume.second"].line == 7
    assert rs["aws_ebs_volume.second"].attributes == {"encrypted": False, "size": 10}  # comments dropped


def test_sample_12_literal_types():
    a = by_address(load("12_literal_types.tf"))["aws_ebs_volume.types"].attributes
    assert a["b_true"] is True and a["b_false"] is False
    assert a["b_str_true"] == "true" and isinstance(a["b_str_true"], str)  # D14: no coercion
    assert a["n_int"] == 22 and a["n_str"] == "22" and a["n_float"] == 1.5 and a["n_neg"] == -1
    assert a["s_minus_one"] == "-1"
    assert a["null_val"] == Unresolved("null")  # D13
    assert a["empty_str"] == ""
    assert a["escaped"] == 'a"b'
    assert a["nested_obj"] == {"k": "v", "n": 1} and not isinstance(a["nested_obj"], Block)
    assert a["tags"] == {"Name": "x"} and not isinstance(a["tags"], Block)


def test_sample_13_syntax_error_raises_sanitised_failure():
    with pytest.raises(ParseFailure):
        load("13_syntax_error.tf")


def test_sample_14_role_inline_policy_block():
    rs = by_address(load("14_two_blocks_same_type.tf"))
    assert rs["aws_iam_role.r"].attributes["inline_policy"] == [{"name": "p1", "policy": "{}"}]
    assert isinstance(rs["aws_iam_role.r"].attributes["inline_policy"][0], Block)
    assert "inline_policy" not in rs["aws_iam_role.no_inline"].attributes


@pytest.mark.parametrize("name", ["15_comments_only.tf", "16_whitespace_only.tf"])
def test_samples_15_16_no_resources(name):
    doc = load(name)
    assert doc.resources == [] and doc.excluded_addresses == ()


def test_every_spike_sample_has_a_contract_test():
    covered = {"01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "12", "13", "14", "15", "16"}
    present = {p.name[:2] for p in SAMPLES.glob("*.tf")}
    assert present == covered


# ------------------------------------------------------------------ §7.3 count / for_each rules

@pytest.mark.parametrize(("count", "expected"), [
    ("1", ("yes", None)), ("3", ("yes", None)),
    ("var.n", ("unknown", "count_non_literal")), ("var.create ? 1 : 0", ("unknown", "count_non_literal")),
    ('"1"', ("unknown", "count_non_literal")), ("1.0", ("unknown", "count_non_literal")),
    ("-1", ("unknown", "count_non_literal")), ("true", ("unknown", "count_non_literal")),
    ("null", ("unknown", "count_non_literal")),
])
def test_count_rules(count, expected):
    r = norm(f'resource "aws_db_instance" "d" {{\n  count = {count}\n}}\n').resources[0]
    assert (r.existence, r.existence_reason) == expected


def test_count_zero_excluded():
    doc = norm('resource "aws_db_instance" "d" {\n  count = 0\n  publicly_accessible = true\n}\n')
    assert doc.resources == [] and doc.excluded_addresses == ("aws_db_instance.d",)


def test_for_each_wins_over_literal_count():
    r = norm('resource "aws_db_instance" "d" {\n  count = 1\n  for_each = var.x\n}\n').resources[0]
    assert (r.existence, r.existence_reason) == ("unknown", "for_each")


def test_duplicate_addresses_unknown_and_line_null():
    doc = norm('resource "aws_s3_bucket" "b" {}\nresource "aws_s3_bucket" "b" {\n  count = 0\n}\n')
    assert [(r.existence, r.existence_reason, r.line) for r in doc.resources] == [
        ("unknown", "duplicate_address", None), ("unknown", "duplicate_address", None)]


# ------------------------------------------------------------------ value rules

@pytest.mark.parametrize(("raw", "expected"), [
    (True, True), (0, 0), (2.5, 2.5), (None, Unresolved("null")),
    ('"plain"', "plain"), ('""', ""), ('"a\\nb"', "a\nb"), ('"\\u0041"', "A"),
    ('"x-${var.y}"', INTERP), ('"%{ if true }x%{ endif }"', INTERP), ('"$${literal}"', INTERP),
    ('"\\u0024{x}"', INTERP),
    ("${var.x}", REF), ("${local.a.b}", REF), ("${data.t.n.attr}", REF), ("${module.m.out}", REF),
    ("${each.value}", REF), ("${count.index}", REF),
    ("${aws_s3_bucket.b.id}", Unresolved("reference", ref=("aws_s3_bucket", "b", "id"))),
    ("${aws_s3_bucket.b.id[0]}", REF), ("${aws_s3_bucket.b}", REF),
    ("${file(\"x\")}", EXPR), ("${var.a ? 1 : 0}", EXPR), ("${[for x in var.y : x]}", EXPR),
    ("${jsonencode(var.doc)}", EXPR), ("${jsonencode([1, 2])}", EXPR),
    ("${merge(jsonencode({a = 1}), {})}", EXPR),
    ("bare", Unresolved("unsupported")),
    (['"a"', "${var.b}"], ["a", REF]),
])
def test_value_rules(raw, expected):
    assert normalize_value(raw) == expected


def test_jsonencode_composite_expression_is_not_treated_as_document():
    assert normalize_value('${jsonencode({a = 1}) == jsonencode({b = 2})}') == EXPR


def test_jsonencode_object_document_normalised_recursively():
    v = normalize_value('${jsonencode({"A" = "x", B = [var.c, 1], C = null})}')
    assert isinstance(v, JsonEncoded)
    assert v.document == {"A": "x", "B": [REF, 1], "C": Unresolved("null")}


def test_attribute_form_ingress_is_list_of_plain_dicts_not_blocks():
    """D16 needs block vs attribute form to be distinguishable."""
    r = norm('resource "aws_security_group" "s" {\n  ingress = [{ from_port = 22 }]\n}\n').resources[0]
    assert r.attributes["ingress"] == [{"from_port": 22}]
    assert not isinstance(r.attributes["ingress"][0], Block)


def test_nested_blocks_inside_blocks_and_nested_dynamic():
    src = '''
resource "aws_s3_bucket" "c" {
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}
resource "aws_x_y" "z" {
  outer {
    dynamic "inner" {
      for_each = var.v
      content {}
    }
  }
}
'''
    rs = by_address(norm(src))
    sse = rs["aws_s3_bucket.c"].attributes["server_side_encryption_configuration"]
    assert sse == [{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]}]
    assert isinstance(sse[0]["rule"][0], Block)
    assert rs["aws_x_y.z"].attributes["outer"][0]["__dynamic__"] == [DynamicBlock("inner")]


def test_non_resource_blocks_are_ignored():
    src = ('variable "v" {}\nprovider "aws" {}\nlocals {\n  a = 1\n}\ndata "aws_x_y" "d" {}\n'
           'module "m" {\n  source = "./m"\n}\nresource "aws_s3_bucket" "b" {}\n')
    assert [r.address for r in norm(src).resources] == ["aws_s3_bucket.b"]


def test_unlabelled_resource_with_unquoted_labels_is_not_invented():
    """Lines are only stored when the parser provides them; resources keep None otherwise."""
    from app.engine.parser import ParsedDocument

    data = {"resource": [{'"aws_s3_bucket"': {'"b"': {"__is_block__": True}}}]}
    doc = normalize(ParsedDocument(data=data, resource_lines={}))
    assert doc.resources[0].line is None


# ------------------------------------------------------------------ memory-only guarantees (§7.2)

SECRET_SRC = f'''
resource "aws_db_instance" "db" {{
  password            = "{FAKE_SECRET}"
  other               = "${{var.x}}-{FAKE_SECRET}"
  publicly_accessible = false
}}
'''


def _secret_resource() -> Resource:
    return norm(SECRET_SRC).resources[0]


def test_raw_block_is_available_in_memory_but_not_a_dataclass_field():
    r = _secret_resource()
    assert isinstance(r.raw_block, dict)  # in memory for the duration of the scan
    assert "raw_block" not in {f.name for f in dataclasses.fields(Resource)}
    assert "raw_block" not in dataclasses.asdict(r)
    assert r.attributes["password"] == FAKE_SECRET  # literal kept in memory for the secret-aware evaluators
    assert FAKE_SECRET not in repr(r)  # neither raw_block nor attribute values appear in repr
    assert FAKE_SECRET not in str(r)


def test_raw_block_excluded_from_repr_and_equality():
    a, b = _secret_resource(), _secret_resource()
    object.__setattr__(b, "_raw_block", {"different": True})
    assert a == b
    assert "raw" not in repr(a)


def test_resource_cannot_be_pickled_or_deep_copied():
    r = _secret_resource()
    with pytest.raises(TypeError):
        pickle.dumps(r)
    with pytest.raises(TypeError):
        copy.deepcopy(r)


def test_unresolved_never_holds_expression_text():
    other = _secret_resource().attributes["other"]
    assert other == INTERP
    assert FAKE_SECRET not in repr(other)
    assert {f.name for f in dataclasses.fields(Unresolved)} == {"reason", "ref"}


def test_jsonencoded_repr_hides_document():
    v = normalize_value(f'${{jsonencode({{k = "{FAKE_SECRET}"}})}}')
    assert isinstance(v, JsonEncoded) and FAKE_SECRET not in repr(v)


def test_normalised_document_and_parsed_document_hold_no_source_text():
    parsed = parse_hcl(SECRET_SRC)
    assert {f.name for f in dataclasses.fields(type(parsed))} == {"data", "resource_lines"}
    assert {f.name for f in dataclasses.fields(NormalizedDocument)} == {"resources", "excluded_addresses"}
    assert FAKE_SECRET not in repr(parsed)
