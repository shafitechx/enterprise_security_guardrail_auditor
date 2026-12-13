"""Small helpers shared by integration tests."""
from __future__ import annotations

from typing import Any


def assert_error(resp, status: int, code: str) -> dict[str, Any]:
    """Assert the single structured error shape and that FastAPI's default `detail` never appears."""
    assert resp.status_code == status, (resp.status_code, resp.text)
    body = resp.json()
    assert set(body) == {"error"}, body
    assert body["error"]["code"] == code, body
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert '"detail"' not in resp.text and "Traceback" not in resp.text
    return body


def control_id(client, key: str) -> int:
    for c in client.get("/api/controls").json():
        if c["control_key"] == key:
            return c["id"]
    raise KeyError(key)


def policy_id(client, key: str) -> int:
    for p in client.get("/api/policies").json():
        if p["policy_key"] == key:
            return p["id"]
    raise KeyError(key)


def new_control_payload(**overrides: Any) -> dict[str, Any]:
    payload = {
        "control_key": "TF-CUSTOM-RDS-MULTIAZ",
        "name": "RDS without Multi-AZ",
        "description": "Custom control used by tests.",
        "resource_types": ["aws_db_instance"],
        "evaluator_type": "attribute_match",
        "parameters_json": {"attribute": "multi_az", "fail_when": {"operator": "equals", "value": False},
                            "on_missing": "PASS"},
        "severity": "HIGH",
        "remediation": "Enable multi_az.",
    }
    payload.update(overrides)
    return payload


def upload(client, content: bytes, policy_key: str = "AWS-PRODUCTION", filename: str = "main.tf", pid: int | None = None):
    """POST /api/scans with one file and a policy (by key, or an explicit id)."""
    if pid is None:
        pid = policy_id(client, policy_key)
    return client.post("/api/scans", files={"file": (filename, content)}, data={"policy_id": str(pid)})


def sg_open(name: str, port: int = 22) -> str:
    return (f'resource "aws_security_group" "{name}" {{\n  ingress {{\n    protocol    = "tcp"\n'
            f'    from_port   = {port}\n    to_port     = {port}\n    cidr_blocks = ["0.0.0.0/0"]\n  }}\n}}\n')


# Every AWS-PRODUCTION control except SSH conclusively PASSes on this file (R1 baseline).
ALL_PASS_EXCEPT_SG = """
resource "aws_iam_policy" "read" {
  policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"arn:aws:s3:::b/*\\"}]}"
}
resource "aws_db_instance" "db" {
  engine              = "postgres"
  publicly_accessible = false
}
resource "aws_ebs_volume" "v" {
  size      = 10
  encrypted = true
}
resource "aws_s3_bucket" "b" {
  bucket = "guardrail-r1-bucket"
}
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_acl" "b" {
  bucket = aws_s3_bucket.b.id
  acl    = "private"
}
resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
resource "aws_cloudtrail" "t" {
  enable_logging = true
}
"""


def leak_check_lines(source: str) -> tuple[list[str], set[str]]:
    """Source lines (12+ chars, stripped) that must never appear in outputs, and the lines excluded because they
    occur verbatim in seeded control/policy metadata (e.g. remediation "Set encrypted = true"), which is stored
    legitimately. Callers pin the excluded set so the check cannot silently weaken."""
    import json

    from app.seed.data import SEED_CONTROLS, SEED_POLICIES

    seed_text = json.dumps([SEED_CONTROLS, SEED_POLICIES])
    lines = [ln.strip() for ln in source.splitlines() if len(ln.strip()) >= 12]
    excluded = {ln for ln in lines if ln in seed_text}
    return [ln for ln in lines if ln not in excluded], excluded
