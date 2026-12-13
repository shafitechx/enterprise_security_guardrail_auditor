# End-to-end demo run (REQUIREMENTS §20)

Every command below was executed against the running system, and every value comes from that command's actual response in this run. Nothing was typed by hand.

| Item | Value |
|---|---|
| Code under test | commit `6621c80` (branch `main`) |
| API started | 2026-12-13T23:38:03Z with `make api` → `.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000` |
| Dashboard started | 2026-12-13T23:38:02Z with `make dashboard` → `.venv/bin/streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501 …` |
| API versions | GuardRail 0.1.0, python-hcl2 8.2.0 |
| Walkthrough | 2026-12-13T23:39:09Z → 2026-12-13T23:39:10Z (UTC) |
| Database | the local `guardrail.db` (git-ignored). It already held earlier manual scans, so scan ids do not start at 1 |

## Summary — AWS-PRODUCTION (10 controls, total weight 64)

| File | Scan | HTTP | Score | Highest failed severity | FAIL | INCONCLUSIVE | PASS | NOT_APPLICABLE | Coverage | Findings |
|---|---|---|---|---|---|---|---|---|---|---|
| `insecure.tf` | #4 | 201 | **100** | CRITICAL | 10 | 0 | 0 | 0 | 10 of 10 applicable controls conclusively assessed | 14 |
| `ambiguous.tf` | #5 | 201 | **0** | None | 0 | 8 | 2 | 0 | 2 of 10 applicable controls conclusively assessed | 0 |
| `secure.tf` | #6 | 201 | **0** | None | 0 | 0 | 10 | 0 | 10 of 10 applicable controls conclusively assessed | 0 |

**Snapshot integrity:** after `TF-AWS-SG-SSH-OPEN` was changed from 10 to 20, the earlier scan #4 still reads score 100 with numerator 64 and denominator 64, and its snapshot still records weight 10. The new scan #7 of the same file, run after the edit, used the new weight (numerator 74, denominator 74). The weight was then restored to 10.


## Step 1 — `/health` and `/docs` (§20.1)

- **2026-12-13T23:39:09Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/health
  ```

  - Body: `{"status":"ok","version":"0.1.0","python_hcl2":"8.2.0"}`

- **2026-12-13T23:39:09Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' -o /dev/null http://127.0.0.1:8000/docs
  ```

  - Interactive OpenAPI docs page served.

- **2026-12-13T23:39:09Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/openapi.json
  ```

  - 10 API paths: `/api/controls`, `/api/controls/{control_id}`, `/api/controls/{control_id}/archive`, `/api/policies`, `/api/policies/{policy_id}`, `/api/scans`, `/api/scans/{scan_id}`, `/api/scans/{scan_id}/findings`, `/api/settings`, `/health`

- **2026-12-13T23:39:09Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8501/_stcore/health
  ```

  - Dashboard health body: `ok`

- **2026-12-13T23:39:09Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' -o /dev/null http://127.0.0.1:8501/
  ```

  - Dashboard page served.


## Step 2 — ten seeded controls, three policies, control reuse (§20.2)

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/controls
  ```

  - 10 controls returned.

  | Control | Evaluator | Severity | Weight | Status |
  |---|---|---|---|---|
  | `TF-AWS-SG-SSH-OPEN` | `network_exposure` | CRITICAL | 10 | ACTIVE |
  | `TF-AWS-SG-RDP-OPEN` | `network_exposure` | CRITICAL | 10 | ACTIVE |
  | `TF-AWS-IAM-WILDCARD` | `iam_wildcard` | CRITICAL | 10 | ACTIVE |
  | `TF-GENERIC-SECRET` | `secret_pattern` | CRITICAL | 10 | ACTIVE |
  | `TF-AWS-RDS-PUBLIC` | `attribute_match` | HIGH | 5 | ACTIVE |
  | `TF-AWS-EBS-ENCRYPT` | `attribute_match` | HIGH | 5 | ACTIVE |
  | `TF-AWS-S3-PUBLIC-BLOCK` | `related_resource` | HIGH | 5 | ACTIVE |
  | `TF-AWS-S3-PUBLIC-ACL` | `related_resource` | HIGH | 5 | ACTIVE |
  | `TF-AWS-S3-ENCRYPT-INTENT` | `related_resource` | MEDIUM | 2 | ACTIVE |
  | `TF-AWS-CLOUDTRAIL` | `attribute_match` | MEDIUM | 2 | ACTIVE |

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/policies
  ```

  - 3 policies returned.

  | Policy | Status | Controls |
  |---|---|---|
  | `AWS-PRODUCTION` | ACTIVE | 10: TF-AWS-SG-SSH-OPEN, TF-AWS-SG-RDP-OPEN, TF-AWS-IAM-WILDCARD, TF-GENERIC-SECRET, TF-AWS-RDS-PUBLIC, TF-AWS-EBS-ENCRYPT, TF-AWS-S3-PUBLIC-BLOCK, TF-AWS-S3-PUBLIC-ACL, TF-AWS-S3-ENCRYPT-INTENT, TF-AWS-CLOUDTRAIL |
  | `AWS-BASELINE` | ACTIVE | 4: TF-AWS-SG-SSH-OPEN, TF-AWS-SG-RDP-OPEN, TF-AWS-IAM-WILDCARD, TF-GENERIC-SECRET |
  | `AWS-STORAGE` | ACTIVE | 4: TF-AWS-EBS-ENCRYPT, TF-AWS-S3-PUBLIC-BLOCK, TF-AWS-S3-PUBLIC-ACL, TF-AWS-S3-ENCRYPT-INTENT |

  - Controls reused by more than one policy (each stored once): TF-AWS-EBS-ENCRYPT, TF-AWS-IAM-WILDCARD, TF-AWS-S3-ENCRYPT-INTENT, TF-AWS-S3-PUBLIC-ACL, TF-AWS-S3-PUBLIC-BLOCK, TF-AWS-SG-RDP-OPEN, TF-AWS-SG-SSH-OPEN, TF-GENERIC-SECRET


## Step 3 — open one control (§20.3)

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/controls/1
  ```

  - Evaluator `network_exposure`, severity CRITICAL, weight 10, resource types aws_security_group, aws_security_group_rule, aws_vpc_security_group_ingress_rule
  - Parameters: `{"port": 22, "protocols": ["tcp", "6", "-1"]}`
  - Remediation: Restrict SSH ingress to known administrative CIDRs or a bastion security group, or remove it and use AWS Systems Manager Session Manager.


## Step 4 — scan `insecure.tf` with AWS-PRODUCTION (§20.4)

- **2026-12-13T23:39:10Z** · HTTP **201**

  ```bash
  curl -sS -w '\n%{http_code}' -F file=@tests/fixtures/insecure.tf -F policy_id=1 http://127.0.0.1:8000/api/scans
  ```

  - Scan **#4**, status COMPLETED, policy AWS-PRODUCTION
  - Risk score **100** (exact 100.0); numerator 64, denominator 64
  - Highest failed severity: **CRITICAL**
  - Control outcomes: FAIL 10, INCONCLUSIVE 0, PASS 0, NOT_APPLICABLE 0
  - Coverage: 10 of 10 applicable controls conclusively assessed; skipped controls: 0

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/4
  ```

  - 16 resource-level results: FAIL 14, PASS 2

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/4/findings
  ```

  - 14 findings (one per FAIL resource-level result).

  | Severity | Control | Resource | Finding |
  |---|---|---|---|
  | CRITICAL | `TF-AWS-SG-SSH-OPEN` | `aws_security_group.ssh_open` | Security group allows SSH (TCP/22) from the internet |
  | CRITICAL | `TF-AWS-SG-SSH-OPEN` | `aws_security_group.all_open` | Security group allows SSH (TCP/22) from the internet |
  | CRITICAL | `TF-AWS-SG-RDP-OPEN` | `aws_security_group.all_open` | Security group allows RDP (TCP/3389) from the internet |
  | CRITICAL | `TF-AWS-IAM-WILDCARD` | `aws_iam_policy.admin` | IAM policy allows all actions on all resources |
  | CRITICAL | `TF-GENERIC-SECRET` | `insecure.tf:4` | Hardcoded secret literal in Terraform source |
  | CRITICAL | `TF-GENERIC-SECRET` | `insecure.tf:37` | Hardcoded secret literal in Terraform source |
  | HIGH | `TF-AWS-RDS-PUBLIC` | `aws_db_instance.public_db` | RDS instance is publicly accessible |
  | HIGH | `TF-AWS-EBS-ENCRYPT` | `aws_ebs_volume.unencrypted` | EBS volume encryption not declared |
  | HIGH | `TF-AWS-S3-PUBLIC-BLOCK` | `aws_s3_bucket.public` | S3 bucket Block Public Access not fully declared |
  | HIGH | `TF-AWS-S3-PUBLIC-BLOCK` | `aws_s3_bucket.assets` | S3 bucket Block Public Access not fully declared |
  | HIGH | `TF-AWS-S3-PUBLIC-ACL` | `aws_s3_bucket.public` | S3 bucket declares a public ACL |
  | HIGH | `TF-AWS-S3-PUBLIC-ACL` | `aws_s3_bucket.assets` | S3 bucket declares a public ACL |
  | MEDIUM | `TF-AWS-S3-ENCRYPT-INTENT` | `aws_s3_bucket.public` | S3 bucket encryption intent not declared |
  | MEDIUM | `TF-AWS-CLOUDTRAIL` | `aws_cloudtrail.trail` | CloudTrail logging explicitly disabled |


## Step 5 — masked secret evidence and network evidence, no raw source (§20.5)

  - Secret finding `insecure.tf:4` evidence: `{"line": 4, "masked_value": "AKIA****************", "pattern_set": "aws_access_key"}`
  - Secret finding `insecure.tf:37` evidence: `{"line": 37, "masked_value": "********", "pattern_set": "generic_password_assignment"}`
  - Network finding `aws_security_group.ssh_open` evidence: `{"cidr": "0.0.0.0/0", "from_port": 22, "ingress_index": 0, "protocol": "tcp", "to_port": 22}`
  - Leak check over every response body captured so far (11 bodies): the fixture's secret literals and its 1 secret-bearing source lines appear **0** times.
  - Evidence keys seen across all findings: action, anchor, attribute, cidr, declarations, effect, from_port, ingress_index, line, masked_value, observed_value, pattern_set, protocol, resource, statement_index, to_port. No `raw_block` or source field: **True**.


## Step 6 — scan `ambiguous.tf`: INCONCLUSIVE instead of guessed PASS (§20.6)

- **2026-12-13T23:39:10Z** · HTTP **201**

  ```bash
  curl -sS -w '\n%{http_code}' -F file=@tests/fixtures/ambiguous.tf -F policy_id=1 http://127.0.0.1:8000/api/scans
  ```

  - Scan **#5**, status COMPLETED, policy AWS-PRODUCTION
  - Risk score **0** (exact 0.0); numerator 0, denominator 15
  - Highest failed severity: **None**
  - Control outcomes: FAIL 0, INCONCLUSIVE 8, PASS 2, NOT_APPLICABLE 0
  - Coverage: 2 of 10 applicable controls conclusively assessed; skipped controls: 0

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/5
  ```

  - 14 resource-level results: INCONCLUSIVE 12, PASS 2

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/5/findings
  ```

  - 0 findings (one per FAIL resource-level result).

  | Control | Resource | Reason |
  |---|---|---|
  | `TF-AWS-SG-SSH-OPEN` | `aws_security_group.dynamic_rules` | dynamic "ingress" block is not expanded; not analysed |
  | `TF-AWS-SG-SSH-OPEN` | `aws_security_group_rule.ssh` | unsupported rule resource; not analysed |
  | `TF-AWS-SG-RDP-OPEN` | `aws_security_group.dynamic_rules` | dynamic "ingress" block is not expanded; not analysed |
  | `TF-AWS-SG-RDP-OPEN` | `aws_security_group_rule.ssh` | unsupported rule resource; not analysed |
  | `TF-AWS-IAM-WILDCARD` | `aws_iam_policy.generated` | policy statements are unresolved (expression) |
  | `TF-AWS-IAM-WILDCARD` | `aws_iam_policy.from_document` | policy is unresolved (reference); not a supported literal form |
  | `TF-AWS-IAM-WILDCARD` | `aws_iam_role.app` | inline role policy not analysed |
  | `TF-AWS-RDS-PUBLIC` | `aws_db_instance.maybe_public` | publicly_accessible is unresolved (reference); value not known statically |
  | `TF-AWS-EBS-ENCRYPT` | `aws_ebs_volume.conditional` | resource existence unknown: non-literal count; not evaluated |
  | `TF-AWS-S3-PUBLIC-BLOCK` | `aws_s3_bucket.env_logs` | companion with literal name may belong to this bucket |
  | `TF-AWS-S3-ENCRYPT-INTENT` | `aws_s3_bucket.env_logs` | unresolved companion of type aws_s3_bucket_server_side_encryption_configuration may apply |
  | `TF-AWS-CLOUDTRAIL` | `aws_cloudtrail.per_region` | resource existence unknown: for_each is not expanded in P0; not evaluated |


## Step 7 — scan `secure.tf`: zero FAIL (§20.7)

- **2026-12-13T23:39:10Z** · HTTP **201**

  ```bash
  curl -sS -w '\n%{http_code}' -F file=@tests/fixtures/secure.tf -F policy_id=1 http://127.0.0.1:8000/api/scans
  ```

  - Scan **#6**, status COMPLETED, policy AWS-PRODUCTION
  - Risk score **0** (exact 0.0); numerator 0, denominator 64
  - Highest failed severity: **None**
  - Control outcomes: FAIL 0, INCONCLUSIVE 0, PASS 10, NOT_APPLICABLE 0
  - Coverage: 10 of 10 applicable controls conclusively assessed; skipped controls: 0

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/6
  ```

  - 11 resource-level results: PASS 11

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/6/findings
  ```

  - 0 findings (one per FAIL resource-level result).


## Step 8 — edit a control weight, then re-read the earlier scan: snapshot integrity (§20.8)

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/4
  ```

  - Before the edit, scan #4: `{"risk_score": 100.0, "display": 100, "numerator": 64.0, "denominator": 64.0, "snapshot_risk_weight": 10.0, "snapshot_weight_used": 10.0, "aggregate_weight_used": 10.0, "result_weight_used": [10.0, 10.0]}`

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' -X PUT -H 'Content-Type: application/json' -d '{"risk_weight": 20.0}' http://127.0.0.1:8000/api/controls/1
  ```

  - TF-AWS-SG-SSH-OPEN weight changed 10 → 20.

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/4
  ```

  - After the edit, scan #4: `{"risk_score": 100.0, "display": 100, "numerator": 64.0, "denominator": 64.0, "snapshot_risk_weight": 10.0, "snapshot_weight_used": 10.0, "aggregate_weight_used": 10.0, "result_weight_used": [10.0, 10.0]}`
  - Unchanged: **True**

  A new scan of the same file uses the edited weight, while the earlier scan above keeps its own:

- **2026-12-13T23:39:10Z** · HTTP **201**

  ```bash
  curl -sS -w '\n%{http_code}' -F file=@tests/fixtures/insecure.tf -F policy_id=1 http://127.0.0.1:8000/api/scans
  ```

  - Scan **#7**, status COMPLETED, policy AWS-PRODUCTION
  - Risk score **100** (exact 100.0); numerator 74, denominator 74
  - Highest failed severity: **CRITICAL**
  - Control outcomes: FAIL 10, INCONCLUSIVE 0, PASS 0, NOT_APPLICABLE 0
  - Coverage: 10 of 10 applicable controls conclusively assessed; skipped controls: 0

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' -X PUT -H 'Content-Type: application/json' -d '{"risk_weight": 10.0}' http://127.0.0.1:8000/api/controls/1
  ```

  - Weight restored to 10 (demo clean-up).

- **2026-12-13T23:39:10Z** · HTTP **200**

  ```bash
  curl -sS -w '\n%{http_code}' http://127.0.0.1:8000/api/scans/4
  ```

  - Earlier scan #4 after the restore: unchanged **True**.


## Step 9 — test output and CI (§20.9)

  - The full suite was run again after this walkthrough, from 2026-12-13T23:39:24Z to 2026-12-13T23:40:35Z (UTC), with `make test > docs/evidence/test-run.txt 2>&1` (`make test` runs `.venv/bin/python -m pytest`). Exit code **0**; **1097 passed, 0 failed**, 1 warning (the known `StarletteDeprecationWarning`). Its unedited output is [`test-run.txt`](test-run.txt).
  - **GitHub Actions:** not run yet. Nothing has been pushed, and the workflow runs only on push (Step 15 gate). No CI result is claimed.
