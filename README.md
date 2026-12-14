# GuardRail — Enterprise Security Guardrail Auditor

[![tests](https://github.com/shafitechx/enterprise_security_guardrail_auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/shafitechx/enterprise_security_guardrail_auditor/actions/workflows/tests.yml)

The badge shows the real GitHub Actions status of the `tests` workflow (`.github/workflows/tests.yml`). It reports nothing until the repository has been pushed and the workflow has run.

> [!WARNING]
> **Local, single-user demonstration only. There is no authentication.**
> - The API and the dashboard bind to `127.0.0.1` by default. Never expose them on a network interface or the internet.
> - Anyone who can reach the API can read every scan and change every control and policy.

## Purpose

GuardRail statically analyses **one uploaded Terraform `.tf` file** against a configurable security policy. It then reports, per control and per resource, whether the declared infrastructure **PASS**es, **FAIL**s, is **INCONCLUSIVE**, or is **NOT_APPLICABLE**.

It is a review aid for Terraform intent, not a cloud-posture scanner:
- Nothing is deployed, planned or executed.
- No cloud account is contacted.

## Features

- **Ten seeded AWS controls** in three policies (AWS-PRODUCTION, AWS-BASELINE, AWS-STORAGE). They cover:
  - SSH and RDP open to the internet;
  - IAM `*:*`;
  - hard-coded secrets;
  - public RDS;
  - unencrypted EBS;
  - S3 Block Public Access, public ACLs and encryption intent;
  - disabled CloudTrail logging.
- **Configurable controls and policies.** Edit metadata, severity, weight and JSON parameters, all validated by strict schemas. Archive controls, and associate controls with policies. All of this works through the API or the dashboard.
- **Five evaluators:** `attribute_match`, `network_exposure`, `iam_wildcard`, `secret_pattern` and `related_resource` (anchor/companion matching for S3).
- **Four honest outcomes.** Anything that cannot be decided statically (variables, `for_each`, `dynamic` blocks, unsupported forms) is **INCONCLUSIVE** with a reason, never a guessed PASS.
- **Risk score:** `100 × Σ weight(FAIL controls) ÷ Σ weight(PASS + FAIL controls)`, shown with the highest failed severity and conclusive coverage. When nothing is conclusive the score is **N/A**, not 0.
- **Secrets are never stored or shown.** Source text is held in memory only. Evidence is allow-listed and redacted twice (by each evaluator and again globally), and AWS keys appear as `AKIA****************`.
- **Scan history.** Each scan keeps an immutable snapshot of the policy, control definitions and settings used.
- **Streamlit dashboard** with a plain-language verdict, a Plotly risk gauge, filters and a per-control score breakdown. It talks to the backend **only** through the HTTP API. Colours meet WCAG AA contrast, and every colour is paired with a text label.

## Architecture

```mermaid
flowchart LR
  U[User browser] -->|127.0.0.1:8501| D[Streamlit dashboard<br/>dashboard/]
  D -->|HTTP only<br/>API_BASE_URL| API

  subgraph API["FastAPI backend · 127.0.0.1:8000 (app/)"]
    MW[Upload limit middleware<br/>size enforced before multipart parsing]
    R[Routes + strict Pydantic schemas]
    V[Upload validation<br/>extension · empty · size · UTF-8]
    P[Parser<br/>python-hcl2 8.2.0, never executed,<br/>sanitised errors]
    N[Normaliser<br/>Resource · Unresolved · DynamicBlock · JsonEncoded]
    RUN[Runner<br/>registry → existence guard → evaluator → global redaction]
    EV[Evaluators<br/>attribute_match · network_exposure · iam_wildcard ·<br/>secret_pattern · related_resource]
    AG[Aggregation §9 + risk §10]
    MW --> R --> V --> P --> N --> RUN --> EV --> RUN --> AG
  end

  AG -->|one transaction:<br/>scan, results, findings, snapshot| DB[(SQLite<br/>metadata + redacted results only)]
  R <--> DB
```

- **Engine** (`app/engine/`): pure Python. It does no I/O and imports no database modules. Evaluators see only the normalised model, never raw parser output, and architecture tests enforce this.
- **Persistence:** SQLite via SQLAlchemy. It stores scan metadata, SHA-256, byte size, redacted results, findings and the snapshot, but **never** the uploaded source.
- **Details:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) covers the data flow, normalised model, evaluator registry and parameter schemas, threat boundaries and the decision log (D1–D120).

## Setup

Requires Python 3.12 and `make`. No cloud account or credentials are needed.

```bash
git clone https://github.com/shafitechx/enterprise_security_guardrail_auditor.git
cd enterprise_security_guardrail_auditor
make install              # creates .venv and installs the exactly pinned requirements.txt
cp .env.example .env      # optional; every default is already local-only
```

`.env` is read **only by the API**. The dashboard and `make` read their settings from the process environment or the command line, as the table shows. `.env.example` groups its lines the same way.

| Setting | Default | Read by | How to change |
|---|---|---|---|
| `DATABASE_URL` | `sqlite:///./guardrail.db` | API (`.env` or environment) | Local SQLite file (git-ignored) |
| `MAX_UPLOAD_BYTES` | unset → stored setting, 1 MiB | API (`.env` or environment) | Commented out in `.env.example`. When set, it takes precedence and `PUT /api/settings` cannot change the effective limit (`GET /api/settings` reports `"max_upload_bytes_source": "env"`) |
| `API_BASE_URL` | `http://127.0.0.1:8000` | Dashboard (process environment) | `API_BASE_URL=http://127.0.0.1:9000 make dashboard` |
| `API_HOST` / `API_PORT` | `127.0.0.1` / `8000` | `make api` (Make variables) | `make api API_PORT=9000` |
| `DASH_HOST` / `DASH_PORT` (aliases `DASHBOARD_HOST` / `DASHBOARD_PORT`) | `127.0.0.1` / `8501` | `make dashboard` (Make variables); `.streamlit/config.toml` | `make dashboard DASH_PORT=8600` or `DASHBOARD_PORT=8600 make dashboard`. `DASH_*` wins when both are set |

## Run

```bash
make api          # FastAPI on http://127.0.0.1:8000 (interactive docs at /docs)
make dashboard    # Streamlit on http://127.0.0.1:8501, in a second terminal
make run          # or: both servers in one terminal (Ctrl+C stops both)
make test         # full pytest suite (uses temporary databases; never touches ./guardrail.db)
```

On first start the API creates the database and seeds the ten controls, three policies and default settings. Seeding is idempotent: restarts never duplicate seed data or undo your edits.

**Scan from the command line:**

```bash
curl -s http://127.0.0.1:8000/api/policies | python -m json.tool      # find the policy id
curl -s -F "file=@tests/fixtures/insecure.tf" -F "policy_id=1" http://127.0.0.1:8000/api/scans
```

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness and versions |
| `GET, POST /api/controls`; `GET, PUT /api/controls/{id}`; `POST /api/controls/{id}/archive` | Controls |
| `GET, POST /api/policies`; `GET, PUT /api/policies/{id}` | Policies |
| `GET, PUT /api/settings` | Severity weights, upload limit |
| `POST /api/scans` | Upload one `.tf` (multipart `file`, `policy_id`) and scan synchronously |
| `GET /api/scans`; `GET /api/scans/{id}`; `GET /api/scans/{id}/findings` | History, results, snapshot, findings |

Errors always have the shape `{"error": {"code", "message"}}`, using the error catalogue in REQUIREMENTS §13.

**Dashboard screens.** The sidebar lists them in workflow order and shows whether the API is reachable, plus a glossary of the four outcomes. Every screen opens with a one-line purpose and a "How this page works" panel.
- **Dashboard:**
  - summary cards (scans run, findings in the latest scan, ACTIVE controls, policies ready to scan);
  - the latest completed scan with its verdict, risk gauge, highest failed severity, outcome chart and coverage;
  - recent scans.

  A newer scan that failed to parse is reported, never shown as the result. Before the first scan, a getting-started guide is shown.
- **New Scan:**
  1. Choose an ACTIVE policy, with a preview of the controls and total weight that will be evaluated.
  2. Upload one `.tf` file; the rules and limit are stated.
  3. Run.

  The result stays on the page.
- **Results:** the verdict and risk panel, then four tabs:
  - **Control outcomes:** one row per control, plus skipped controls;
  - **Resource results:** filterable;
  - **Findings:** filterable, most severe first, with labelled redacted evidence and remediation;
  - **How the score is calculated:** the formula with numbers, and each control's role.

  A scan with any INCONCLUSIVE control is never presented as clean.
- **History:** filterable list. Each scan's saved snapshot is shown as readable tables, including each control's weight and status at scan time next to its current values.
- **Controls:** filter, view, then edit metadata, weight, ACTIVE/INACTIVE status and JSON parameters (with a per-evaluator hint). Archiving asks for confirmation, and archived controls are read-only. **New control** creates one from a valid per-evaluator template; the evaluator and parameters are always validated by the API, and no custom code or regex is accepted.
- **Policies:** see which policies are ready to scan; create and edit them. Archived controls cannot be newly added, a new key is checked before saving, and archiving a policy asks for confirmation.

Streamlit may suggest installing `watchdog` for faster reloads while developing. It is optional, and it is not in the pinned requirements.

### Screenshots

Captured from the running application during the recorded demo run ([`docs/evidence/demo-run.md`](docs/evidence/demo-run.md)). Scan numbers match that record. None of them is mocked.

| Screenshot | Screen | What it shows |
|---|---|---|
| [`01-api-docs.png`](docs/screenshots/01-api-docs.png) | API docs | FastAPI interactive docs listing the endpoints |
| [`02-dashboard.png`](docs/screenshots/02-dashboard.png) | Dashboard | Summary cards and the latest scan (#7, `insecure.tf`): failed verdict, score 100, highest failed severity CRITICAL |
| [`03-controls.png`](docs/screenshots/03-controls.png) | Controls | The ten seeded controls, with `TF-AWS-SG-SSH-OPEN` selected |
| [`04-policies.png`](docs/screenshots/04-policies.png) | Policies | The three policies with their readiness, and the AWS-PRODUCTION edit form |
| [`05-new-scan.png`](docs/screenshots/05-new-scan.png) | New Scan | Policy choice (10 ACTIVE controls, total weight 64), upload rules and the disabled Run button before a file is chosen |
| [`06-results-insecure.png`](docs/screenshots/06-results-insecure.png) | Results, scan #4 | The `insecure.tf:4` secret finding, with only the masked value `AKIA****************` shown |
| [`07-results-network-evidence.png`](docs/screenshots/07-results-network-evidence.png) | Results, scan #4 | The `aws_security_group.ssh_open` finding, with its ingress evidence (TCP 22 from `0.0.0.0/0`) |
| [`08-score-explanation.png`](docs/screenshots/08-score-explanation.png) | Results, scan #4 | How the score is calculated: 100 × 64 ÷ 64, with the per-control breakdown |
| [`09-results-ambiguous.png`](docs/screenshots/09-results-ambiguous.png) | Results, scan #5 | `ambiguous.tf`: amber incomplete-assessment verdict, 8 INCONCLUSIVE and 2 PASS, coverage 2 of 10 |
| [`10-results-secure.png`](docs/screenshots/10-results-secure.png) | Results, scan #6 | `secure.tf`: all 10 applicable controls passed, score 0 |
| [`11-history-snapshot.png`](docs/screenshots/11-history-snapshot.png) | History, scan #4 | Scan details and the controls as they were at scan time, compared with their current settings |

![Dashboard](docs/screenshots/02-dashboard.png)

![Incomplete assessment for ambiguous.tf](docs/screenshots/09-results-ambiguous.png)

## Supported and unsupported resource forms

Every form not listed as supported is either ignored (out of scope) or reported **INCONCLUSIVE**. It is never silently PASSed.

**General**
- **Supported:** a single `.tf` file (HCL2, UTF-8; a BOM is accepted). `resource` blocks with literal values. Literal `count` (`count = 0` removes the resource).
- **INCONCLUSIVE:**
  - `var.*`, `local.*`, `data.*` and module references;
  - interpolated strings and function calls;
  - non-literal `count` (e.g. `var.x ? 1 : 0`) and any `for_each`;
  - duplicate resource addresses;
  - `null` values;
  - type mismatches (`"true"` is not `true`).
- **Not analysed:**
  - modules, `.tfvars`, variable defaults and provider defaults;
  - multiple files, `.tf.json` and plan JSON.
  - Only the secret scan reads `data`, `variable`, `locals` and `provider` blocks.

| Control | Supported | Unsupported / not covered |
|---|---|---|
| **TF-AWS-SG-SSH-OPEN**, **TF-AWS-SG-RDP-OPEN** (`network_exposure`) | Inline `ingress` blocks on `aws_security_group`: protocol (`tcp`, `6`, `-1`, case-insensitive), port ranges and IPv4/IPv6 CIDRs. "Unrestricted" means prefix length 0 | `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule` → INCONCLUSIVE ("unsupported rule resource; not analysed"). `dynamic "ingress"` → INCONCLUSIVE. Non-empty attribute-form `ingress = [...]` → INCONCLUSIVE. Egress is ignored. Sources from security groups, prefix lists or `self` → PASS |
| **TF-AWS-IAM-WILDCARD** (`iam_wildcard`) | `policy` on `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` as a literal JSON string, a heredoc without interpolation, or `jsonencode({...})` of an object literal | `data.aws_iam_policy_document.*.json`, `file()`, `templatefile()`, interpolated heredocs, `jsonencode(var.x)` and `jsonencode` containing `for` expressions → INCONCLUSIVE. `aws_iam_role` `inline_policy` → INCONCLUSIVE. `NotAction`/`NotResource` → INCONCLUSIVE. Not analysed: trust policies (`assume_role_policy`), bucket/resource policies, service wildcards such as `s3:*`, and managed-policy attachments (`aws_iam_*_policy_attachment`, e.g. `AdministratorAccess`) |
| **TF-GENERIC-SECRET** (`secret_pattern`) | Whole raw file including comments: AWS access key IDs (`AKIA`/`ASIA`), non-empty quoted literals assigned to password/secret/token/api_key-like names, private-key blocks | References and `${...}` interpolations never match. No user-supplied regex. A PASS is **not** proof that the file has no secrets |
| **TF-AWS-RDS-PUBLIC** (`attribute_match`) | `publicly_accessible` on `aws_db_instance` | `aws_rds_cluster`, `aws_rds_cluster_instance` |
| **TF-AWS-EBS-ENCRYPT** (`attribute_match`) | `encrypted` on `aws_ebs_volume` | `aws_instance` `root_block_device`/`ebs_block_device`, launch-template volumes, `aws_ebs_encryption_by_default` |
| **TF-AWS-S3-PUBLIC-BLOCK** (`related_resource`) | `aws_s3_bucket` with a v4+ `aws_s3_bucket_public_access_block` companion (all four flags literal `true`) | `aws_s3_account_public_access_block`, bucket policies, Object Ownership |
| **TF-AWS-S3-PUBLIC-ACL** (`related_resource`) | Legacy inline `acl` on `aws_s3_bucket`, and v4+ `aws_s3_bucket_acl` `acl` | `access_control_policy` grants (a companion without `acl` → INCONCLUSIVE), `aws_s3_bucket_policy`, `aws_s3_bucket_ownership_controls` |
| **TF-AWS-S3-ENCRYPT-INTENT** (`related_resource`) | Legacy inline `server_side_encryption_configuration` block, and v4+ `aws_s3_bucket_server_side_encryption_configuration` | Encryption algorithm or KMS key quality, and account defaults |
| **TF-AWS-CLOUDTRAIL** (`attribute_match`) | `enable_logging` on `aws_cloudtrail` | Trail scope, multi-region, log validation and destination settings |

**How S3 companions are matched to buckets:**
- **Matched:** a companion whose `bucket` is `aws_s3_bucket.<name>.id` or `.bucket`, or whose literal equals the bucket's literal name.
- **INCONCLUSIVE ("unresolved companion of type T may apply"):** a companion with `bucket = var.x`. It could apply to any bucket, so other buckets' PASS or default outcomes become INCONCLUSIVE.
- **INCONCLUSIVE ("conflicting configuration"):** two same-type companions matching one bucket.
- **Unknown existence:** a companion with a non-literal `count` or a `for_each`.

## Known limitations

(REQUIREMENTS §22)

- **Scope of analysis:**
  - One-file static analysis is not a full Terraform project or deployed-cloud assessment.
  - Variables, modules, dynamic expressions, `for_each` and provider defaults may remain unresolved.
  - Cross-resource checks require resolvable in-file relationships.
  - Ten controls are not comprehensive compliance coverage.
- **IAM:** scope is limited to supported literal policy forms. Trust and resource policies, service wildcards, role inline policies and managed-policy attachments (e.g. `AdministratorAccess`) are not analysed.
- **Network:** scope is inline `aws_security_group` ingress only.
- **Related resource types outside a control's scope** (e.g. `aws_rds_cluster_instance`, launch-template volumes) are not covered; see the table above.
- **S3:** findings describe declared IaC intent, not effective bucket state.
  - AWS has applied SSE-S3 by default since January 2023, and Block Public Access by default on new buckets since April 2023.
  - Object Ownership and Block Public Access can override ACLs.
- **Secrets:** scanning can produce false positives and cannot guarantee that every secret is detected.
- **Risk score:** a weighted failure ratio, not a probability or certification. Read it together with the highest failed severity and the coverage.
- **Access:** no authentication; local single-user demonstration only.
- CloudFormation is not supported in this version (planned, see roadmap).

## Test fixtures contain only fake secrets

Some fixtures deliberately contain "secrets" so the secret scanner has something to find (`tests/fixtures/insecure.tf` and some unit tests). Every one of them is either:
- the **AWS documented example key ID** `AKIAIOSFODNN7EXAMPLE`, or
- an **obviously fake string** such as `hunter2-fake-insecure`.

None are real credentials, and a test (`test_fixture_secrets_are_documented_examples_or_obviously_fake`) enforces this. `.env`, `*.db` and uploads are git-ignored and never committed.

## Tests

- **Command:** `make test` (or `.venv/bin/python -m pytest`).
- **What it covers:**
  - parser-contract tests;
  - unit tests per evaluator, one per Appendix A row;
  - golden-file tests on the three fixtures (`tests/fixtures/{secure,insecure,ambiguous}.tf` vs `expected_results.json`);
  - API, persistence, atomicity and leak tests;
  - dashboard tests (Streamlit AppTest against a live API on `127.0.0.1`);
  - architecture tests (no code execution; the dashboard never imports the database layer).
- **Coverage report:** [`docs/APPENDIX_A_COVERAGE.md`](docs/APPENDIX_A_COVERAGE.md) maps every Appendix A row to its tests. It is regenerated by `.venv/bin/python -m tests.appendix_coverage` and checked for staleness by the suite.

## AI transparency statement

- **Scoping:** the requirements and project scoping (`docs/REQUIREMENTS.md`) were drafted with AI assistance before implementation.
- **Implementation:** Claude Code was the single tool for application implementation, debugging, tests and implementation documentation, working from those requirements under human direction and review. Claude Code did not author the earlier scoping work.
- **Prompt log:** every prompt given to Claude Code is logged verbatim, in order, in [`prompts.md`](prompts.md), with the real session start timestamp.

## Cleanup statement

No cloud resources or accounts were created for this project.
