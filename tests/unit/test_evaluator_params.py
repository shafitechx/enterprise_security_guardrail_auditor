"""Evaluator parameter schemas and the explicit registry (REQUIREMENTS §7.1, §8, §11.2)."""
from __future__ import annotations

import pytest

from app.engine.registry import REGISTRY, InvalidParameters, UnknownEvaluator, validate_parameters
from app.seed.data import SEED_CONTROLS


def test_registry_is_explicit_and_immutable():
    assert set(REGISTRY) == {"attribute_match", "network_exposure", "iam_wildcard", "secret_pattern", "related_resource"}
    with pytest.raises(TypeError):
        REGISTRY["evil"] = None  # type: ignore[index]


@pytest.mark.parametrize("control", SEED_CONTROLS, ids=lambda c: c["control_key"])
def test_every_seed_control_validates(control):
    validate_parameters(control["evaluator_type"], control["parameters_json"])


@pytest.mark.parametrize("name", ["", "python_eval", "Attribute_Match", "os.system", "attribute_match "])
def test_unknown_evaluator_rejected(name):
    with pytest.raises(UnknownEvaluator):
        validate_parameters(name, {})


ATTR = {"attribute": "encrypted", "fail_when": {"operator": "equals", "value": True}, "on_missing": "PASS"}


@pytest.mark.parametrize(("evaluator", "params"), [
    ("attribute_match", {**ATTR, "code": "__import__('os')"}),                     # extra field
    ("attribute_match", {**ATTR, "on_missing": "INCONCLUSIVE"}),
    ("attribute_match", {**ATTR, "attribute": "Bad Name"}),
    ("attribute_match", {**ATTR, "fail_when": {"operator": "regex", "value": ".*"}}),
    ("attribute_match", {**ATTR, "fail_when": {"operator": "in", "value": "x"}}),
    ("attribute_match", {**ATTR, "fail_when": {"operator": "in", "value": []}}),
    ("attribute_match", {**ATTR, "fail_when": {"operator": "equals", "value": [1]}}),
    ("attribute_match", {**ATTR, "quantifier": "some"}),
    ("attribute_match", {"attribute": "encrypted", "fail_when": {"operator": "equals", "value": True}}),  # on_missing mandatory
    ("network_exposure", {"port": "22", "protocols": ["tcp"]}),                     # strict: no str→int coercion
    ("network_exposure", {"port": 70000, "protocols": ["tcp"]}),
    ("network_exposure", {"port": 22, "protocols": []}),
    ("network_exposure", {"port": 22, "protocols": ["tcp; rm -rf /"]}),
    ("iam_wildcard", {"policy_attributes": {}}),
    ("iam_wildcard", {"policy_attributes": {"aws_iam_policy": "policy"}, "regex": ".*"}),
    ("secret_pattern", {"pattern_sets": ["(a+)+$"]}),                                # no user regex (ReDoS)
    ("secret_pattern", {"pattern_sets": []}),
    ("secret_pattern", {"pattern_sets": ["aws_access_key", "aws_access_key"]}),
    ("secret_pattern", {"pattern_sets": ["aws_access_key"], "custom_regex": "AKIA.*"}),
    ("related_resource", {"anchor_type": "aws_s3_bucket", "inline": None, "companions": [], "on_missing": "PASS"}),
    ("related_resource", {"anchor_type": "aws_s3_bucket", "inline": {"kind": "present"}, "companions": [],
                          "on_missing": "PASS"}),                                    # inline present needs block
    ("related_resource", {"anchor_type": "aws_s3_bucket", "inline": {"kind": "eval", "x": 1}, "companions": [],
                          "on_missing": "PASS"}),
    ("related_resource", {"anchor_type": "aws_s3_bucket", "inline": None,
                          "companions": [{"type": "aws_s3_bucket_acl", "kind": "all_true", "attributes": []}],
                          "on_missing": "PASS"}),
    ("related_resource", {"anchor_type": "aws_s3_bucket", "companions": [], "on_missing": "PASS"}),  # inline required key
])
def test_invalid_parameters_rejected(evaluator, params):
    with pytest.raises(InvalidParameters) as info:
        validate_parameters(evaluator, params)
    assert info.value.summary


def test_strict_mode_does_not_coerce_string_booleans():
    with pytest.raises(InvalidParameters):
        validate_parameters("attribute_match", {**ATTR, "fail_when": {"operator": "equals", "value": {"x": 1}}})
    p = validate_parameters("attribute_match", {**ATTR, "fail_when": {"operator": "equals", "value": "true"}})
    assert p.fail_when.value == "true" and isinstance(p.fail_when.value, str)


def test_error_summary_never_echoes_submitted_values():
    secret = "SuperSecretFakeValue123"
    with pytest.raises(InvalidParameters) as info:
        validate_parameters("network_exposure", {"port": secret, "protocols": ["tcp"]})
    assert secret not in info.value.summary and "port" in info.value.summary


def test_non_dict_parameters_rejected():
    with pytest.raises(InvalidParameters):
        validate_parameters("attribute_match", ["not", "a", "dict"])  # type: ignore[arg-type]
