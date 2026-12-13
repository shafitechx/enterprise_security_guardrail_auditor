"""Seed data: exactly ten controls (REQUIREMENTS §11, parameters verbatim from §11.2), three policies (§6)
and SystemSetting defaults (§5, §10, §12). Descriptions carry the §11.1 on_missing rationale and §8.6 framing.
"""
from __future__ import annotations

from typing import Any

NETWORK_TYPES = ["aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"]
IAM_TYPES = ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy", "aws_iam_role"]

SEED_CONTROLS: list[dict[str, Any]] = [
    {
        "control_key": "TF-AWS-SG-SSH-OPEN",
        "name": "Security group allows SSH (TCP/22) from the internet",
        "description": "Inline ingress on aws_security_group exposing TCP port 22 to an unrestricted IPv4/IPv6 CIDR "
                       "(prefix length 0). Standalone aws_security_group_rule and aws_vpc_security_group_ingress_rule "
                       "resources are observed but not analysed in P0 and are reported INCONCLUSIVE.",
        "resource_types": NETWORK_TYPES,
        "evaluator_type": "network_exposure",
        "parameters_json": {"port": 22, "protocols": ["tcp", "6", "-1"]},
        "severity": "CRITICAL",
        "risk_weight": 10,
        "remediation": "Restrict SSH ingress to known administrative CIDRs or a bastion security group, or remove "
                       "it and use AWS Systems Manager Session Manager.",
    },
    {
        "control_key": "TF-AWS-SG-RDP-OPEN",
        "name": "Security group allows RDP (TCP/3389) from the internet",
        "description": "Inline ingress on aws_security_group exposing TCP port 3389 to an unrestricted IPv4/IPv6 CIDR "
                       "(prefix length 0). Standalone rule resources are observed but not analysed in P0 "
                       "(INCONCLUSIVE).",
        "resource_types": NETWORK_TYPES,
        "evaluator_type": "network_exposure",
        "parameters_json": {"port": 3389, "protocols": ["tcp", "6", "-1"]},
        "severity": "CRITICAL",
        "risk_weight": 10,
        "remediation": "Restrict RDP ingress to known administrative CIDRs, a VPN or a bastion, or use "
                       "Fleet Manager / Session Manager instead of exposing RDP.",
    },
    {
        "control_key": "TF-AWS-IAM-WILDCARD",
        "name": "IAM policy allows all actions on all resources",
        "description": "A policy statement with Effect Allow whose Action and Resource both contain the exact "
                       "wildcard \"*\". Service wildcards (e.g. s3:*) and ARN patterns are out of scope. "
                       "aws_iam_role inline_policy blocks are observed but not analysed (INCONCLUSIVE).",
        "resource_types": IAM_TYPES,
        "evaluator_type": "iam_wildcard",
        "parameters_json": {"policy_attributes": {"aws_iam_policy": "policy", "aws_iam_role_policy": "policy",
                                                  "aws_iam_user_policy": "policy", "aws_iam_group_policy": "policy"}},
        "severity": "CRITICAL",
        "risk_weight": 10,
        "remediation": "Replace Action \"*\" / Resource \"*\" with the specific actions and resource ARNs required "
                       "(least privilege).",
    },
    {
        "control_key": "TF-GENERIC-SECRET",
        "name": "Hardcoded secret literal in Terraform source",
        "description": "File-scoped scan of the raw source (including comments) with named built-in pattern sets: "
                       "AWS access key IDs, quoted password/secret/token/api_key assignments and private key blocks. "
                       "No match is not proof that the file contains no secrets.",
        "resource_types": ["*"],
        "evaluator_type": "secret_pattern",
        "parameters_json": {"pattern_sets": ["aws_access_key", "generic_password_assignment", "private_key_block"]},
        "severity": "CRITICAL",
        "risk_weight": 10,
        "remediation": "Remove the secret from source, rotate it, and supply it via a secrets manager, a sensitive "
                       "variable or an ephemeral resource.",
    },
    {
        "control_key": "TF-AWS-RDS-PUBLIC",
        "name": "RDS instance is publicly accessible",
        "description": "aws_db_instance with publicly_accessible = true. on_missing = PASS: public access is not "
                       "requested in IaC; this matches the provider default of false.",
        "resource_types": ["aws_db_instance"],
        "evaluator_type": "attribute_match",
        "parameters_json": {"attribute": "publicly_accessible", "fail_when": {"operator": "equals", "value": True},
                            "on_missing": "PASS"},
        "severity": "HIGH",
        "risk_weight": 5,
        "remediation": "Set publicly_accessible = false and reach the database through private subnets, a VPN or "
                       "a bastion.",
    },
    {
        "control_key": "TF-AWS-EBS-ENCRYPT",
        "name": "EBS volume encryption not declared",
        "description": "aws_ebs_volume whose encrypted attribute is not true. on_missing = FAIL: encryption intent "
                       "must be declared. Account-level default EBS encryption may still apply; this control "
                       "reports declared IaC intent only.",
        "resource_types": ["aws_ebs_volume"],
        "evaluator_type": "attribute_match",
        "parameters_json": {"attribute": "encrypted", "fail_when": {"operator": "not_equals", "value": True},
                            "on_missing": "FAIL"},
        "severity": "HIGH",
        "risk_weight": 5,
        "remediation": "Set encrypted = true (optionally with kms_key_id) on the volume.",
    },
    {
        "control_key": "TF-AWS-S3-PUBLIC-BLOCK",
        "name": "S3 bucket Block Public Access not fully declared",
        "description": "Each aws_s3_bucket needs a matching aws_s3_bucket_public_access_block with all four flags "
                       "true. on_missing = FAIL: Block Public Access intent must be declared. AWS has enabled Block "
                       "Public Access by default on new buckets since April 2023; this is about explicit, reviewable "
                       "intent, not effective access or account-level settings.",
        "resource_types": ["aws_s3_bucket", "aws_s3_bucket_public_access_block"],
        "evaluator_type": "related_resource",
        "parameters_json": {"anchor_type": "aws_s3_bucket", "inline": None,
                            "companions": [{"type": "aws_s3_bucket_public_access_block", "kind": "all_true",
                                            "attributes": ["block_public_acls", "ignore_public_acls",
                                                           "block_public_policy", "restrict_public_buckets"]}],
                            "on_missing": "FAIL"},
        "severity": "HIGH",
        "risk_weight": 5,
        "remediation": "Add aws_s3_bucket_public_access_block for the bucket with block_public_acls, "
                       "ignore_public_acls, block_public_policy and restrict_public_buckets all set to true.",
    },
    {
        "control_key": "TF-AWS-S3-PUBLIC-ACL",
        "name": "S3 bucket declares a public ACL",
        "description": "Declared public-read / public-read-write ACL, inline on aws_s3_bucket or via aws_s3_bucket_acl. "
                       "This reports a declared ACL, not effective public access: Object Ownership and Block Public "
                       "Access can override ACL behaviour. on_missing = PASS: no ACL declared means no public ACL "
                       "is declared.",
        "resource_types": ["aws_s3_bucket", "aws_s3_bucket_acl"],
        "evaluator_type": "related_resource",
        "parameters_json": {"anchor_type": "aws_s3_bucket",
                            "inline": {"kind": "value_in_fails", "attribute": "acl",
                                       "values": ["public-read", "public-read-write"]},
                            "companions": [{"type": "aws_s3_bucket_acl", "kind": "value_in_fails", "attribute": "acl",
                                            "values": ["public-read", "public-read-write"]}],
                            "on_missing": "PASS"},
        "severity": "HIGH",
        "risk_weight": 5,
        "remediation": "Use acl = \"private\" (or remove ACLs and set Object Ownership to BucketOwnerEnforced); "
                       "grant access through narrowly scoped bucket policies instead.",
    },
    {
        "control_key": "TF-AWS-S3-ENCRYPT-INTENT",
        "name": "S3 bucket encryption intent not declared",
        "description": "Each aws_s3_bucket should declare server-side encryption inline or via "
                       "aws_s3_bucket_server_side_encryption_configuration. on_missing = FAIL: encryption intent must "
                       "be declared. Absence does not prove objects are unencrypted: AWS has applied SSE-S3 by default "
                       "to new objects since January 2023.",
        "resource_types": ["aws_s3_bucket", "aws_s3_bucket_server_side_encryption_configuration"],
        "evaluator_type": "related_resource",
        "parameters_json": {"anchor_type": "aws_s3_bucket",
                            "inline": {"kind": "present", "block": "server_side_encryption_configuration"},
                            "companions": [{"type": "aws_s3_bucket_server_side_encryption_configuration",
                                            "kind": "present"}],
                            "on_missing": "FAIL"},
        "severity": "MEDIUM",
        "risk_weight": 2,
        "remediation": "Add aws_s3_bucket_server_side_encryption_configuration (SSE-S3 or SSE-KMS) for the bucket.",
    },
    {
        "control_key": "TF-AWS-CLOUDTRAIL",
        "name": "CloudTrail logging explicitly disabled",
        "description": "aws_cloudtrail with enable_logging = false. on_missing = PASS: only an explicit false is a "
                       "violation; this matches the provider default of true.",
        "resource_types": ["aws_cloudtrail"],
        "evaluator_type": "attribute_match",
        "parameters_json": {"attribute": "enable_logging", "fail_when": {"operator": "equals", "value": False},
                            "on_missing": "PASS"},
        "severity": "MEDIUM",
        "risk_weight": 2,
        "remediation": "Set enable_logging = true (or remove the attribute) so the trail records API activity.",
    },
]

ALL_CONTROL_KEYS = [c["control_key"] for c in SEED_CONTROLS]

SEED_POLICIES: list[dict[str, Any]] = [
    {
        "policy_key": "AWS-PRODUCTION",
        "name": "AWS Production Security Policy",
        "description": "All ten seeded controls.",
        "control_keys": ALL_CONTROL_KEYS,
    },
    {
        "policy_key": "AWS-BASELINE",
        "name": "AWS Baseline (Development) Policy",
        "description": "Network exposure, IAM wildcard and hardcoded secrets.",
        "control_keys": ["TF-AWS-SG-SSH-OPEN", "TF-AWS-SG-RDP-OPEN", "TF-AWS-IAM-WILDCARD", "TF-GENERIC-SECRET"],
    },
    {
        "policy_key": "AWS-STORAGE",
        "name": "AWS Storage Security Policy",
        "description": "S3 and EBS storage controls.",
        "control_keys": ["TF-AWS-S3-PUBLIC-BLOCK", "TF-AWS-S3-PUBLIC-ACL", "TF-AWS-S3-ENCRYPT-INTENT",
                         "TF-AWS-EBS-ENCRYPT"],
    },
]

DEFAULT_SEVERITY_WEIGHTS = {"CRITICAL": 10.0, "HIGH": 5.0, "MEDIUM": 2.0, "LOW": 1.0}
DEFAULT_MAX_UPLOAD_BYTES = 1_048_576

SETTING_SEVERITY_WEIGHTS = "severity_weights"
SETTING_MAX_UPLOAD_BYTES = "max_upload_bytes"
SEED_SETTINGS: dict[str, Any] = {
    SETTING_SEVERITY_WEIGHTS: DEFAULT_SEVERITY_WEIGHTS,
    SETTING_MAX_UPLOAD_BYTES: DEFAULT_MAX_UPLOAD_BYTES,
}
