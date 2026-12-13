"""S10 and A14: secrets and source text never leave memory (REQUIREMENTS §8.4, §15, Appendix A S10/A14).

A file with several fake secrets is evaluated by every implemented seeded control. The results are persisted
with the Phase 3 persistence service (FAIL → one Finding) and read back through the HTTP API. The raw secret
values and every non-trivial source line must be absent from:
  * the engine results,
  * every API response body (scan list, scan detail, findings),
  * every row of every database table,
  * every log record emitted at any level while evaluating, persisting and serving.

The scan pipeline (POST /api/scans) arrives in Phase 5 and will reuse these assertions end to end.
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict

import pytest
from sqlalchemy import select

from app.core.database import Base
from app.engine.normalizer import normalize
from app.engine.parser import parse_hcl
from app.engine.registry import get_spec
from app.engine.results import ControlSpec, ScanContext
from app.engine.runner import run_control
from app.models import ControlResult, Finding, Policy, Scan, utcnow
from app.seed.data import SEED_CONTROLS, SEED_POLICIES
from app.services.scan_persistence import persist_completed_scan

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRETS = [AWS_KEY, "hunter2-fake-db-password", "hunter2-fake-api-token", "MIIEfakeFAKEnotARealKey0123456789"]

SOURCE = f"""# rotated key, do not use: {AWS_KEY}
resource "aws_db_instance" "db" {{
  engine              = "postgres"
  password            = "hunter2-fake-db-password"
  publicly_accessible = false
}}

resource "aws_s3_bucket" "logs" {{
  bucket = "guardrail-leak-test-logs"
}}

locals {{
  client = {{ api_key = "hunter2-fake-api-token", access_key = "{AWS_KEY}" }}
  pem    = <<EOT
-----BEGIN RSA PRIVATE KEY-----
MIIEfakeFAKEnotARealKey0123456789
-----END RSA PRIVATE KEY-----
EOT
}}
"""
# Lines identical to seeded control/policy metadata (e.g. the RDS remediation "Set publicly_accessible = false
# and ...") are stored legitimately and cannot prove a leak; they are excluded. The exclusion is pinned below.
_SEED_TEXT = json.dumps([SEED_CONTROLS, SEED_POLICIES])
SOURCE_LINES = [ln.strip() for ln in SOURCE.splitlines() if len(ln.strip()) >= 12 and ln.strip() not in _SEED_TEXT]
SEEDS = {c["control_key"]: c for c in SEED_CONTROLS}


def implemented_controls() -> list[dict]:
    return [c for c in SEED_CONTROLS if get_spec(c["evaluator_type"]).evaluate is not None]


def assert_clean(text: str, where: str) -> None:
    for s in SECRETS:
        assert s not in text, f"secret leaked into {where}"
    for line in SOURCE_LINES:
        assert line not in text, f"source line leaked into {where}: {line!r}"


@pytest.fixture
def evaluated(app, client, caplog):
    """Evaluate, persist and serve under full log capture. Returns (records, scan_id, api_bodies)."""
    caplog.set_level(logging.DEBUG)
    doc = normalize(parse_hcl(SOURCE))
    ctx = ScanContext(filename="main.tf", source=SOURCE)
    records = [r for c in implemented_controls() for r in run_control(ControlSpec.from_mapping(c), doc, ctx)]

    with app.state.session_factory() as session:
        now = utcnow()
        policy_id = session.scalar(select(Policy.id).where(Policy.policy_key == "AWS-PRODUCTION"))
        scan = Scan(policy_id=policy_id, filename="main.tf", sha256="0" * 64, byte_size=len(SOURCE),
                    status="COMPLETED", created_at=now, completed_at=now, risk_score=None,
                    summary_json={}, snapshot_json={})
        rows, findings = [], []
        for rec in records:
            control = SEEDS[rec.control_key]
            row = ControlResult(control_key=rec.control_key, resource_address=rec.resource_address,
                                outcome=rec.outcome, severity=control["severity"], weight_used=control["risk_weight"],
                                evidence_json=rec.evidence, explanation=rec.explanation,
                                source_location=rec.source_location, evaluated_at=now)
            rows.append(row)
            if rec.outcome == "FAIL":
                findings.append((row, Finding(title=control["name"], description=control["description"],
                                              severity=control["severity"], weight_used=control["risk_weight"],
                                              remediation=control["remediation"])))
        persist_completed_scan(session, scan, rows, findings)
        scan_id = scan.id

    bodies = {}
    for path in ("/api/scans", f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/findings"):
        response = client.get(path)
        assert response.status_code == 200, path
        bodies[path] = response.text
    return records, scan_id, bodies


def test_S10_secret_fails_exist_and_are_masked(evaluated):
    records, _, _ = evaluated
    secret = [(r.resource_address, r.evidence["pattern_set"], r.evidence["masked_value"])
              for r in records if r.control_key == "TF-GENERIC-SECRET"]
    assert secret == [
        ("main.tf:1", "aws_access_key", "AKIA****************"),
        ("main.tf:4", "generic_password_assignment", "********"),
        ("main.tf:13", "generic_password_assignment", "********"),
        ("main.tf:13", "aws_access_key", "AKIA****************"),
        ("main.tf:15", "private_key_block", "********"),
    ]


def test_S10_engine_results_do_not_contain_source_or_secrets(evaluated):
    records, _, _ = evaluated
    assert_clean(json.dumps([asdict(r) for r in records]), "engine results")


def test_S10_api_responses_do_not_contain_source_or_secrets(evaluated):
    _, scan_id, bodies = evaluated
    assert "TF-GENERIC-SECRET" in bodies[f"/api/scans/{scan_id}"]  # the results really are served
    assert len(json.loads(bodies[f"/api/scans/{scan_id}/findings"])) >= 5
    for path, body in bodies.items():
        assert_clean(body, f"API response {path}")


def test_S10_database_rows_do_not_contain_source_or_secrets(app, evaluated):
    with app.state.session_factory() as session:
        dump = []
        for table in Base.metadata.sorted_tables:
            dump.extend(repr(tuple(row)) for row in session.execute(table.select()))
    text = "\n".join(dump)
    assert "main.tf:4" in text  # the secret results really were persisted
    assert_clean(text, "database rows")


def test_S10_log_records_do_not_contain_source_or_secrets(evaluated, caplog):
    rendered = [caplog.text] + [repr(r.args) + str(r.exc_info) for r in caplog.records]
    assert_clean("\n".join(rendered), "logs")


def test_A14_rds_passes_on_public_access_and_password_is_a_separate_secret_fail(evaluated):
    records, _, _ = evaluated
    rds = [r for r in records if r.control_key == "TF-AWS-RDS-PUBLIC"]
    assert [(r.resource_address, r.outcome, r.evidence) for r in rds] == [
        ("aws_db_instance.db", "PASS", {"attribute": "publicly_accessible", "observed_value": False})]
    assert ("TF-GENERIC-SECRET", "main.tf:4", "FAIL") in [
        (r.control_key, r.resource_address, r.outcome) for r in records]


def test_source_line_exclusions_are_only_seed_metadata():
    """Guard: the metadata exclusion removes exactly one line and never a line containing a secret."""
    all_lines = [ln.strip() for ln in SOURCE.splitlines() if len(ln.strip()) >= 12]
    assert sorted(set(all_lines) - set(SOURCE_LINES)) == ["publicly_accessible = false"]


# ----------------------------------------------------------------------------- end to end through POST /api/scans

def _dump_db(app) -> str:
    with app.state.session_factory() as session:
        return "\n".join(repr(tuple(row)) for table in Base.metadata.sorted_tables
                         for row in session.execute(table.select()))


def test_S10_end_to_end_upload_leaks_nothing_anywhere(app, client, caplog):
    from tests.helpers import upload

    caplog.set_level(logging.DEBUG)
    response = upload(client, SOURCE.encode())
    assert response.status_code == 201, response.text
    scan_id = response.json()["scan_id"]
    secret_fails = [a for a in response.json()["aggregates"] if a["control_key"] == "TF-GENERIC-SECRET"]
    assert secret_fails[0]["outcome"] == "FAIL" and secret_fails[0]["affected_resources"] == 5

    bodies = {"POST /api/scans": response.text}
    for path in ("/api/scans", f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/findings"):
        bodies[path] = client.get(path).text
    snapshot = json.dumps(client.get(f"/api/scans/{scan_id}").json()["snapshot"])

    assert any("scan completed" in r.getMessage() for r in caplog.records)   # capture really saw the pipeline
    outputs = {**bodies, "snapshot": snapshot, "database rows": _dump_db(app),
               "logs": caplog.text + "".join(repr(r.args) for r in caplog.records)}
    for where, text in outputs.items():
        assert_clean(text, where)
        assert "raw_block" not in text, where


def test_S10_parse_error_path_leaks_nothing(app, client, caplog):
    from tests.helpers import upload

    caplog.set_level(logging.DEBUG)
    broken = SOURCE + '\nresource "aws_instance" "x" {\n  password = "hunter2-fake-db-password" {{{\n'
    response = upload(client, broken.encode())
    assert response.status_code == 422 and response.json()["error"]["code"] == "PARSE_ERROR"
    scan_id = response.json()["error"]["scan_id"]
    outputs = {"response": response.text, "detail": client.get(f"/api/scans/{scan_id}").text,
               "database rows": _dump_db(app), "logs": caplog.text}
    for where, text in outputs.items():
        assert_clean(text, where)
