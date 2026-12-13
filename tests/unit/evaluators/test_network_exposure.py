"""network_exposure evaluator (REQUIREMENTS §8.2, §7.3–§7.5) — Appendix A rows N1–N22 plus edge cases.

Unless stated, tests use TF-AWS-SG-SSH-OPEN (port 22, protocols tcp/6/-1) from the seed data (§11.2) and run
through ``run_control`` (registry → existence guard → evaluator → global redaction pass).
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
SSH, RDP = "TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN"
EVIDENCE_KEYS = {"ingress_index", "from_port", "to_port", "protocol", "cidr"}
FAKE_SECRET = "hunter2-fake-sg-secret"


def run(src: str, control: str = SSH) -> list[ResultRecord]:
    return run_control(ControlSpec.from_mapping(SEEDS[control]), normalize(parse_hcl(src)),
                       ScanContext(filename="main.tf", source=src))


def one(src: str, control: str = SSH) -> ResultRecord:
    results = run(src, control)
    assert len(results) == 1, results
    return results[0]


def ingress(protocol='"tcp"', from_port="22", to_port="22", extra="", cidrs='["0.0.0.0/0"]', attr="cidr_blocks") -> str:
    lines = []
    if protocol is not None:
        lines.append(f"    protocol    = {protocol}")
    if from_port is not None:
        lines.append(f"    from_port   = {from_port}")
    if to_port is not None:
        lines.append(f"    to_port     = {to_port}")
    if cidrs is not None:
        lines.append(f"    {attr} = {cidrs}")
    if extra:
        lines.append(extra)
    return "  ingress {\n" + "\n".join(lines) + "\n  }\n"


def sg(*blocks: str, name: str = "web", head: str = "") -> str:
    return f'resource "aws_security_group" "{name}" {{\n{head}' + "".join(blocks) + "}\n"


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

def test_N1_tcp_22_open_ipv4_fails():
    r = one(sg(ingress()))
    assert r.outcome == "FAIL"
    assert r.resource_address == "aws_security_group.web"
    assert r.evidence == {"ingress_index": 0, "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr": "0.0.0.0/0"}


def test_N2_tcp_22_open_ipv6_fails():
    r = one(sg(ingress(cidrs='["::/0"]', attr="ipv6_cidr_blocks")))
    assert r.outcome == "FAIL" and r.evidence["cidr"] == "::/0"


def test_N3_port_range_overlap_fails():
    r = one(sg(ingress(from_port="0", to_port="65535")))
    assert r.outcome == "FAIL"
    assert (r.evidence["from_port"], r.evidence["to_port"]) == (0, 65535)


def test_N4_protocol_minus_one_with_ports_zero_fails():
    r = one(sg(ingress(protocol='"-1"', from_port="0", to_port="0")))
    assert r.outcome == "FAIL" and r.evidence["protocol"] == "-1"


def test_N5_numeric_protocol_6_string_fails():
    assert one(sg(ingress(protocol='"6"'))).outcome == "FAIL"


def test_N6_uppercase_protocol_fails():
    r = one(sg(ingress(protocol='"TCP"')))
    assert r.outcome == "FAIL" and r.evidence["protocol"] == "tcp"


def test_N7_udp_only_passes():
    assert one(sg(ingress(protocol='"udp"'))).outcome == "PASS"


def test_N8_restricted_cidr_passes():
    assert one(sg(ingress(cidrs='["10.0.0.0/8"]'))).outcome == "PASS"


def test_N9_security_groups_source_only_passes():
    block = ingress(cidrs=None, extra="    security_groups = [aws_security_group.lb.id]")
    assert one(sg(block)).outcome == "PASS"


def test_N10_security_group_without_ingress_passes():
    assert one(sg(head='  name = "empty"\n')).outcome == "PASS"


def test_N11_only_egress_open_passes():
    src = sg('  egress {\n    protocol = "tcp"\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n')
    assert one(src).outcome == "PASS"


def test_N12_other_port_open_passes():
    assert one(sg(ingress(from_port="80", to_port="80"))).outcome == "PASS"


def test_N13_unresolved_cidr_is_inconclusive():
    r = one(sg(ingress(cidrs="var.allowed")))
    assert r.outcome == "INCONCLUSIVE"
    assert set(r.evidence) <= EVIDENCE_KEYS


def test_N14_open_entry_plus_unresolved_entry_fails():
    r = one(sg(ingress(), ingress(cidrs="var.x")))
    assert r.outcome == "FAIL" and r.evidence["ingress_index"] == 0


def test_N15_dynamic_ingress_is_inconclusive():
    src = sg('  dynamic "ingress" {\n    for_each = var.rules\n    content {\n      protocol = "tcp"\n    }\n  }\n')
    r = one(src)
    assert r.outcome == "INCONCLUSIVE" and "dynamic" in r.explanation


def test_N16_invalid_cidr_is_inconclusive():
    r = one(sg(ingress(cidrs='["10.0.0.0/33"]')))
    assert r.outcome == "INCONCLUSIVE" and "invalid CIDR" in r.explanation


def test_N17_host_bits_set_prefix_zero_fails():
    r = one(sg(ingress(cidrs='["0.0.0.1/0"]')))
    assert r.outcome == "FAIL" and r.evidence["cidr"] == "0.0.0.1/0"


def test_N18_only_security_group_rule_is_inconclusive_at_rule_address():
    src = ('resource "aws_security_group_rule" "ssh" {\n  type = "ingress"\n  protocol = "tcp"\n  from_port = 22\n'
           '  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}\n')
    results = run(src)
    assert [(r.resource_address, r.outcome) for r in results] == [("aws_security_group_rule.ssh", "INCONCLUSIVE")]
    assert results[0].explanation == "unsupported rule resource; not analysed"
    assert aggregate_outcome([r.outcome for r in results]) == "INCONCLUSIVE"  # not NOT_APPLICABLE


def test_N19_passing_group_plus_vpc_ingress_rule_aggregates_inconclusive():
    src = sg(ingress(cidrs='["10.0.0.0/8"]')) + (
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  ip_protocol = "tcp"\n  cidr_ipv4 = "0.0.0.0/0"\n}\n')
    results = run(src)
    assert [(r.resource_address, r.outcome) for r in results] == [
        ("aws_security_group.web", "PASS"), ("aws_vpc_security_group_ingress_rule.r", "INCONCLUSIVE")]
    assert aggregate_outcome([r.outcome for r in results]) == "INCONCLUSIVE"


def test_N20_security_group_with_for_each_is_inconclusive():
    r = one(sg(ingress(), head="  for_each = var.groups\n"))
    assert r.outcome == "INCONCLUSIVE" and "for_each" in r.explanation


def test_N21_no_security_group_or_rule_resources_is_not_applicable():
    results = run('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n')
    assert results == []
    assert aggregate_outcome([]) == "NOT_APPLICABLE"


def test_N22_rdp_open_fails_rdp_and_passes_ssh():
    src = sg(ingress(from_port="3389", to_port="3389"))
    assert one(src, RDP).outcome == "FAIL"
    assert one(src, RDP).evidence["from_port"] == 3389
    assert one(src, SSH).outcome == "PASS"


# ----------------------------------------------------------------------------- CIDRs

@pytest.mark.parametrize(("attr", "cidr", "expected"), [
    ("cidr_blocks", "0.0.0.0/0", "FAIL"), ("ipv6_cidr_blocks", "::/0", "FAIL"),
    ("ipv6_cidr_blocks", "0::/0", "FAIL"), ("ipv6_cidr_blocks", "::1/0", "FAIL"),
    ("cidr_blocks", "0.0.0.0/1", "PASS"),             # wide but not unrestricted (prefix length must be 0)
    ("cidr_blocks", "203.0.113.7/32", "PASS"), ("ipv6_cidr_blocks", "2001:db8::/32", "PASS"),
    ("cidr_blocks", "0.0.0.0", "PASS"),               # no prefix → /32 host
    ("cidr_blocks", "not-a-cidr", "INCONCLUSIVE"), ("ipv6_cidr_blocks", "::/129", "INCONCLUSIVE"),
    ("cidr_blocks", " 0.0.0.0/0", "INCONCLUSIVE"),    # not a valid literal CIDR as written
])
def test_cidr_classification_uses_ipaddress(attr, cidr, expected):
    assert one(sg(ingress(cidrs=f'["{cidr}"]', attr=attr))).outcome == expected


def test_open_cidr_beside_restricted_and_invalid_cidr_fails():
    assert one(sg(ingress(cidrs='["10.0.0.0/8", "10.0.0.0/33", "0.0.0.0/0"]'))).outcome == "FAIL"


def test_restricted_cidr_list_with_unresolved_element_is_inconclusive():
    assert one(sg(ingress(cidrs='["10.0.0.0/8", var.extra]'))).outcome == "INCONCLUSIVE"


def test_both_ipv4_and_ipv6_lists_are_checked():
    block = ingress(cidrs='["10.0.0.0/8"]', extra='    ipv6_cidr_blocks = ["::/0"]')
    r = one(sg(block))
    assert r.outcome == "FAIL" and r.evidence["cidr"] == "::/0"


def test_non_string_cidr_literal_is_inconclusive():
    assert one(sg(ingress(cidrs="[42]"))).outcome == "INCONCLUSIVE"


@pytest.mark.parametrize("extra", ["    self = true", "    prefix_list_ids = [aws_ec2_managed_prefix_list.p.id]",
                                   "    cidr_blocks = []"])
def test_non_cidr_sources_and_empty_lists_pass(extra):
    assert one(sg(ingress(cidrs=None, extra=extra))).outcome == "PASS"


def test_invalid_cidr_keeps_entry_inconclusive_even_when_protocol_does_not_match():
    """D58: §8.2 says an invalid CIDR literal makes the entry INCONCLUSIVE; not downgraded to PASS."""
    assert one(sg(ingress(protocol='"udp"', cidrs='["10.0.0.0/33"]'))).outcome == "INCONCLUSIVE"


# ----------------------------------------------------------------------------- protocols and ports

@pytest.mark.parametrize(("protocol", "expected"), [
    ("6", "FAIL"),            # numeric literal 6 == "6"
    ('"Tcp"', "FAIL"), ('"-1"', "FAIL"), ("-1", "FAIL"),
    ('"udp"', "PASS"), ('"17"', "PASS"), ('"icmp"', "PASS"), ('"all"', "PASS"),
    ("true", "INCONCLUSIVE"), ("6.0", "INCONCLUSIVE"),
])
def test_protocol_values(protocol, expected):
    assert one(sg(ingress(protocol=protocol))).outcome == expected


@pytest.mark.parametrize(("from_port", "to_port"), [("0", "0"), ("443", "443"), ("var.p", "var.p"), (None, None)])
def test_protocol_minus_one_means_all_ports(from_port, to_port):
    """'-1' exposes every port, whatever (or whether) ports are declared."""
    assert one(sg(ingress(protocol='"-1"', from_port=from_port, to_port=to_port))).outcome == "FAIL"


@pytest.mark.parametrize(("from_port", "to_port", "expected"), [
    ("22", "22", "FAIL"), ("20", "22", "FAIL"), ("22", "30", "FAIL"), ("1", "1024", "FAIL"),
    ("23", "30", "PASS"), ("0", "21", "PASS"),
])
def test_port_overlap_boundaries(from_port, to_port, expected):
    assert one(sg(ingress(from_port=from_port, to_port=to_port))).outcome == expected


@pytest.mark.parametrize(("from_port", "to_port"), [
    ("var.from", "22"), ("22", "var.to"), ('"22"', "22"), (None, "22"), ("22", None), ("30", "20"), ("22.5", "22"),
])
def test_undecidable_ports_are_inconclusive(from_port, to_port):
    """Unresolved, missing, string (D14), reversed (D59) or non-integer ports cannot be decided."""
    assert one(sg(ingress(from_port=from_port, to_port=to_port))).outcome == "INCONCLUSIVE"


@pytest.mark.parametrize("protocol", [None, "var.proto"])
def test_missing_or_unresolved_protocol_with_open_cidr_is_inconclusive(protocol):
    assert one(sg(ingress(protocol=protocol))).outcome == "INCONCLUSIVE"


def test_unresolved_protocol_with_only_restricted_cidrs_passes():
    """Three-valued AND (D57): one definitely-false condition proves the entry exposes nothing."""
    assert one(sg(ingress(protocol="var.proto", cidrs='["10.0.0.0/8"]'))).outcome == "PASS"


def test_udp_with_unresolved_cidr_passes():
    assert one(sg(ingress(protocol='"udp"', cidrs="var.allowed"))).outcome == "PASS"


def test_unresolved_ports_with_other_port_range_known_false():
    assert one(sg(ingress(from_port="80", to_port="var.to", cidrs='["10.0.0.0/8"]'))).outcome == "PASS"


# ----------------------------------------------------------------------------- ingress shapes & precedence

def test_dynamic_ingress_plus_open_static_entry_fails():
    src = sg(ingress(), '  dynamic "ingress" {\n    for_each = var.rules\n    content {}\n  }\n')
    assert one(src).outcome == "FAIL"


def test_dynamic_ingress_plus_passing_static_entry_is_inconclusive():
    src = sg(ingress(cidrs='["10.0.0.0/8"]'), '  dynamic "ingress" {\n    for_each = var.rules\n    content {}\n  }\n')
    assert one(src).outcome == "INCONCLUSIVE"


def test_dynamic_egress_is_ignored():
    src = sg(ingress(cidrs='["10.0.0.0/8"]'), '  dynamic "egress" {\n    for_each = var.rules\n    content {}\n  }\n')
    assert one(src).outcome == "PASS"


@pytest.mark.parametrize(("ingress_attr", "expected"), [
    ("ingress = []", "PASS"),
    ('ingress = [{ protocol = "tcp", from_port = 22, to_port = 22, cidr_blocks = ["0.0.0.0/0"] }]', "INCONCLUSIVE"),
    ("ingress = var.rules", "INCONCLUSIVE"),
])
def test_ingress_attribute_forms(ingress_attr, expected):
    """D16: attribute-form ingress is not an analysed P0 form; an explicit empty list declares no ingress."""
    assert one(sg(head=f"  {ingress_attr}\n")).outcome == expected


def test_second_failing_entry_is_reported_with_its_index():
    r = one(sg(ingress(cidrs='["10.0.0.0/8"]'), ingress(protocol='"-1"', from_port="0", to_port="0")))
    assert r.outcome == "FAIL" and r.evidence["ingress_index"] == 1 and r.evidence["protocol"] == "-1"


def test_multiple_groups_each_get_a_result_with_line():
    src = sg(ingress(), name="a") + sg(ingress(cidrs='["10.0.0.0/8"]'), name="b")
    results = run(src)
    assert [(r.resource_address, r.outcome) for r in results] == [
        ("aws_security_group.a", "FAIL"), ("aws_security_group.b", "PASS")]
    assert results[0].source_location == "1"
    assert aggregate_outcome([r.outcome for r in results]) == "FAIL"


def test_rule_resource_with_literal_count_is_still_unsupported():
    src = 'resource "aws_security_group_rule" "r" {\n  count = 1\n  type = "ingress"\n}\n'
    assert one(src).outcome == "INCONCLUSIVE"


def test_rule_resource_with_count_zero_is_excluded():
    assert run('resource "aws_security_group_rule" "r" {\n  count = 0\n}\n') == []


# ----------------------------------------------------------------------------- evidence & leakage

def test_evidence_keys_are_allow_listed_for_every_outcome():
    srcs = [sg(ingress()), sg(ingress(cidrs='["10.0.0.0/8"]')), sg(ingress(cidrs="var.x")), sg(),
            sg(ingress(cidrs='["10.0.0.0/33"]')), 'resource "aws_security_group_rule" "r" {}\n',
            sg('  dynamic "ingress" {\n    for_each = var.r\n    content {}\n  }\n')]
    for src in srcs:
        for r in run(src):
            assert set(r.evidence) <= EVIDENCE_KEYS, r.evidence


def test_no_source_text_or_secret_values_appear_in_any_result():
    src = sg(ingress(extra=f'    description = "{FAKE_SECRET}"'),
             ingress(cidrs="var.office_cidr_list_secretish"),
             head=f'  description = "{FAKE_SECRET}-group"\n  tags = {{ Owner = "{FAKE_SECRET}-tag" }}\n')
    src += ('resource "aws_security_group_rule" "r" {\n'
            f'  description = "{FAKE_SECRET}-rule"\n  cidr_blocks = ["0.0.0.0/0"]\n}}\n')
    results = run(src)
    assert [r.outcome for r in results] == ["FAIL", "INCONCLUSIVE"]
    assert_no_source_or_secret(results, src, FAKE_SECRET, "office_cidr_list_secretish")


def test_results_are_json_serialisable_records_with_control_key():
    for r in run(sg(ingress())):
        json.dumps(asdict(r))
        assert r.control_key == SSH
