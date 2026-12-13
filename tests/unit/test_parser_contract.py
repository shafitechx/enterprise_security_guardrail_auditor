"""Parser contract tests for the pinned python-hcl2 version (REQUIREMENTS §7.2, §16.2).

Each assertion pins a shape observed in the Phase 0 spike (spikes/README.md). If python-hcl2 is upgraded
and any of these change, the normaliser rules must be revisited before the pin is moved.
"""
from __future__ import annotations

from importlib.metadata import version

import pytest

from app.engine.parser import GENERIC_PARSE_MESSAGE, PARSE_OPTIONS, ParseFailure, parse_hcl

FAKE_SECRET = "SuperSecretFakeValue123"


def _resource(doc, rtype: str, name: str) -> dict:
    matches = [named[f'"{name}"'] for entry in doc.data["resource"]
               for t, named in entry.items() if t == f'"{rtype}"' and f'"{name}"' in named]
    assert len(matches) == 1
    return matches[0]


def test_pinned_parser_version():
    assert version("python-hcl2") == "8.2.0"
    assert PARSE_OPTIONS.with_comments is False
    assert PARSE_OPTIONS.preserve_heredocs is False
    assert PARSE_OPTIONS.strip_string_quotes is False  # quotes distinguish literals from expressions
    assert PARSE_OPTIONS.with_meta is False  # no-op in 8.2.0 (spike item 10)


def test_item1_nested_ingress_blocks_are_list_of_marked_dicts():
    doc = parse_hcl('''
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "TCP"
  }
  egress {
    protocol = "-1"
  }
}
''')
    sg = _resource(doc, "aws_security_group", "web")
    assert isinstance(sg["ingress"], list) and len(sg["ingress"]) == 2
    assert sg["ingress"][0]["__is_block__"] is True
    assert sg["ingress"][0]["from_port"] == 22
    assert sg["ingress"][1]["protocol"] == '"TCP"'
    assert sg["egress"][0]["protocol"] == '"-1"'


def test_item2_list_attribute_keeps_quotes_per_element_and_mixes_expressions():
    doc = parse_hcl('resource "aws_security_group" "l" {\n  ingress {\n    cidr_blocks = ["10.0.0.0/8", var.extra]\n  }\n}\n')
    assert _resource(doc, "aws_security_group", "l")["ingress"][0]["cidr_blocks"] == ['"10.0.0.0/8"', "${var.extra}"]


def test_item3_references_are_unquoted_dollar_strings_and_interpolation_is_quoted():
    doc = parse_hcl('''
resource "aws_db_instance" "db" {
  a = var.public
  b = local.name
  c = data.x.y.z
  d = module.m.id
  e = "${var.p}"
  f = "prefix-${var.env}"
}
''')
    r = _resource(doc, "aws_db_instance", "db")
    assert (r["a"], r["b"], r["c"], r["d"]) == ("${var.public}", "${local.name}", "${data.x.y.z}", "${module.m.id}")
    assert r["e"] == '"${var.p}"'
    assert r["f"] == '"prefix-${var.env}"'


def test_item4_resource_reference():
    doc = parse_hcl('resource "aws_s3_bucket_acl" "x" {\n  bucket = aws_s3_bucket.x.id\n  b2 = aws_s3_bucket.x.bucket\n}\n')
    r = _resource(doc, "aws_s3_bucket_acl", "x")
    assert r["bucket"] == "${aws_s3_bucket.x.id}"
    assert r["b2"] == "${aws_s3_bucket.x.bucket}"


def test_item5_jsonencode_is_one_expression_string():
    doc = parse_hcl('''
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
''')
    pol = _resource(doc, "aws_iam_policy", "p")["policy"]
    assert isinstance(pol, str)
    assert pol.startswith("${jsonencode({") and pol.endswith("})}")


def test_item6_heredoc_becomes_plain_quoted_escaped_string_and_indent_is_trimmed():
    doc = parse_hcl('resource "aws_iam_policy" "h" {\n  policy = <<-EOT\n    {"a": "${var.b}"}\n  EOT\n}\n')
    pol = _resource(doc, "aws_iam_policy", "h")["policy"]
    assert pol.startswith('"') and pol.endswith('"')
    assert "<<" not in pol
    assert pol == '"{\\"a\\": \\"${var.b}\\"}"'


def test_item7_dynamic_block_shape():
    doc = parse_hcl('''
resource "aws_security_group" "d" {
  dynamic "ingress" {
    for_each = var.rules
    content {
      protocol = "tcp"
    }
  }
}
''')
    dyn = _resource(doc, "aws_security_group", "d")["dynamic"]
    assert isinstance(dyn, list) and '"ingress"' in dyn[0]
    assert dyn[0]['"ingress"']["for_each"] == "${var.rules}"


@pytest.mark.parametrize(("expr", "expected"), [
    ("0", 0), ("1", 1), ('"1"', '"1"'), ("var.create ? 1 : 0", "${var.create ? 1 : 0}"),
])
def test_item8_count_values(expr, expected):
    doc = parse_hcl(f'resource "aws_db_instance" "c" {{\n  count = {expr}\n}}\n')
    assert _resource(doc, "aws_db_instance", "c")["count"] == expected


@pytest.mark.parametrize(("expr", "expected"), [
    ('toset(["a"])', '${toset(["a"])}'), ("var.dbs", "${var.dbs}"), ("{ a = 1 }", {"a": 1}),
])
def test_item9_for_each_values(expr, expected):
    doc = parse_hcl(f'resource "aws_db_instance" "f" {{\n  for_each = {expr}\n}}\n')
    assert _resource(doc, "aws_db_instance", "f")["for_each"] == expected


def test_literal_types():
    doc = parse_hcl('''
resource "aws_ebs_volume" "t" {
  bt = true
  bf = false
  bs = "true"
  n  = 22
  ns = "22"
  fl = 1.5
  ng = -1
  nl = null
  es = ""
  esc = "a\\"b"
}
''')
    r = _resource(doc, "aws_ebs_volume", "t")
    assert r["bt"] is True and r["bf"] is False
    assert r["bs"] == '"true"'
    assert r["n"] == 22 and r["ns"] == '"22"' and r["fl"] == 1.5 and r["ng"] == -1
    assert r["nl"] is None
    assert r["es"] == '""'
    assert r["esc"] == '"a\\"b"'


def test_comment_and_whitespace_only_files_parse_to_empty_dict():
    assert parse_hcl("# c\n// d\n/* e */\n").data == {}
    assert parse_hcl("   \n\t\n").data == {}
    assert parse_hcl("").data == {}


def test_duplicate_addresses_are_returned_by_the_parser():
    doc = parse_hcl('resource "aws_s3_bucket" "b" {}\nresource "aws_s3_bucket" "b" {}\n')
    assert len(doc.data["resource"]) == 2


# --- item 10: line metadata --------------------------------------------------------------

def test_item10_resource_lines_from_tree_metadata():
    src = '# leading\n\nresource "aws_ebs_volume" "first" {\n  encrypted = true\n}\n\nresource "aws_ebs_volume" "second" {\n  ingress {\n  }\n}\n'
    doc = parse_hcl(src)
    assert doc.resource_lines == {("aws_ebs_volume", "first"): 3, ("aws_ebs_volume", "second"): 7}


def test_item10_duplicate_address_line_is_none_and_non_resource_blocks_ignored():
    src = ('variable "v" {}\ndata "aws_x" "d" {}\nresource "aws_s3_bucket" "b" {}\n'
           'resource "aws_s3_bucket" "b" {}\nresource "aws_s3_bucket" "c" {}\n')
    doc = parse_hcl(src)
    assert doc.resource_lines == {("aws_s3_bucket", "b"): None, ("aws_s3_bucket", "c"): 5}


def test_parsed_document_repr_hides_data():
    doc = parse_hcl(f'resource "aws_db_instance" "db" {{\n  password = "{FAKE_SECRET}"\n}}\n')
    assert FAKE_SECRET not in repr(doc)


# --- sanitised errors (spike 13_syntax_error) ---------------------------------------------

BROKEN = f'resource "aws_db_instance" "broken" {{\n  password = "{FAKE_SECRET}"\n  publicly_accessible = = true\n'


def test_parse_error_is_sanitised_with_position_only():
    with pytest.raises(ParseFailure) as info:
        parse_hcl(BROKEN)
    exc = info.value
    assert exc.line == 3 and exc.column == 25
    assert str(exc) == f"{GENERIC_PARSE_MESSAGE} at line 3, column 25"
    for text in (str(exc), repr(exc), exc.message):
        assert FAKE_SECRET not in text
        assert "publicly_accessible" not in text and "Token" not in text


def test_parse_error_does_not_chain_the_parser_exception():
    with pytest.raises(ParseFailure) as info:
        parse_hcl(BROKEN)
    assert info.value.__cause__ is None
    assert info.value.__context__ is None


def test_parse_error_traceback_text_contains_no_source():
    import traceback

    with pytest.raises(ParseFailure) as info:
        parse_hcl(BROKEN)
    tb = "".join(traceback.format_exception(info.value))
    assert FAKE_SECRET not in tb
    assert "UnexpectedToken" not in tb


@pytest.mark.parametrize("src", ['resource "a" "b" {', "}", 'x = "unterminated', "resource {{{{"])
def test_various_syntax_errors_raise_parse_failure(src):
    with pytest.raises(ParseFailure) as info:
        parse_hcl(src)
    assert info.value.message.startswith(GENERIC_PARSE_MESSAGE)


def test_parse_failure_without_position():
    assert str(ParseFailure()) == GENERIC_PARSE_MESSAGE
    assert str(ParseFailure(line=4)) == f"{GENERIC_PARSE_MESSAGE} at line 4"
    assert ParseFailure(line=0, column=-1).line is None
