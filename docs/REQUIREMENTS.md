# GuardRail — Enterprise Security Guardrail Auditor

**Final requirements, architecture baseline, acceptance criteria and implementation contract**

**Version 1.6.2 — Final implementation baseline (integrity clarification; scope unchanged) — 13 December 2026**

| Field | Value |
|---|---|
| Project | Project 2 — Enterprise Security Guardrail Auditor (Compliance) |
| Implementation stack | Python 3.12 · FastAPI · SQLAlchemy · SQLite · Streamlit · python-hcl2 · Pydantic v2 · Pytest |
| Implementation agent | Claude Code — single implementation tool |
| Time target (challenge brief) | MVP goal 4–6 hours · maximum window 16 hours |

## Document status and authority

This document is the implementation baseline for GuardRail. It is a project specification, not evidence that the software has been implemented, tested, deployed or certified.

> **Implementation gate:** Claude Code must first produce `docs/ARCHITECTURE.md` containing the architecture, the Phase 0 parser-spike plan, a dependency-ordered work plan and risks. No application code is written until that plan is reviewed and approved.

No further scope changes. Any later change is recorded in `docs/ARCHITECTURE.md` as a decision, not by editing this baseline. Where an implementation question is not answered here, the agent chooses the more conservative outcome (INCONCLUSIVE over PASS), records the decision in `docs/ARCHITECTURE.md`, and adds a test.

---

## 1. Executive summary

GuardRail is a local-first, Python-based, API-first security guardrail auditor. It statically analyses one uploaded Terraform `.tf` file against a selected, configurable policy. It reports **PASS, FAIL, INCONCLUSIVE and NOT_APPLICABLE** outcomes, creates evidence-backed findings for FAIL results, calculates an explainable weighted failure ratio, and preserves scan-time metadata for historical interpretation.

The MVP does not connect to cloud accounts, deploy infrastructure, execute Terraform, evaluate a complete Terraform project or claim comprehensive compliance coverage. It demonstrates reusable controls, policy composition, deterministic assessment, transparent uncertainty and secure handling of untrusted infrastructure files.

**Core workflow:** Manage Controls → Build Policies → Upload Infrastructure → Select Policy → Run Assessment → Review Findings → Review Risk → Remediate → History.

**Key architecture decision:** a hybrid evaluator model. Evaluator logic lives in reviewed, tested Python code; control definitions, parameters, severity, weight, remediation and policy composition are data in SQLite, managed through the API and dashboard. This gives configurability without arbitrary code execution.

## 2. Challenge alignment and non-negotiable constraints

| Requirement | GuardRail implementation |
|---|---|
| Python / API-first / free DB / dashboard | FastAPI backend; SQLite via SQLAlchemy; Streamlit dashboard calls FastAPI only |
| Required opening prompt | Sent first, unmodified; this document does not replace it |
| Single AI implementation tool | Claude Code produces all application code, fixes, tests and implementation documentation. Do not switch tools |
| Prompt audit trail | `prompts.md` records the exact chronological prompts actually sent. Never fabricate or backfill |
| Timer | Record the real start timestamp once. Compute elapsed time from the system clock (e.g. `date`) in every response; never estimate |
| No manual code edits | The candidate does not manually edit application code. The AI agent supplies all code and fixes |
| Submission evidence | Public repository, Tagle Tag summary, actual test evidence, AI-generated deck and truthful cleanup statement |

## 3. Goals, non-goals and scope

### 3.1 P0 goals

- Manage ten reusable security controls and three starter policies.
- Upload exactly one UTF-8 Terraform `.tf` file and run a synchronous static assessment.
- Persist per-resource control results, findings, scan snapshots and basic history.
- Explain risk scoring and distinguish unknown from compliant.
- Demonstrate the workflow through a local Streamlit dashboard and automated tests.

### 3.2 Explicit non-goals

- Cloud credentials, live cloud inventory, deployment or automatic remediation.
- Terraform init/plan/apply, or execution of uploaded files, providers, shell commands or modules.
- Complete Terraform language evaluation, module resolution or provider-default simulation.
- ZIP/multi-file uploads, CloudFormation, compliance-framework certification, multi-tenant SaaS, SSO/RBAC.
- P0 CLI, external-repository CI scanning, scan comparison, exception workflow, full control/policy version-history tables.

## 4. User journey

1. View and edit the seeded controls. The create-control UI is optional and first to cut.
2. Create or edit policies using reusable controls.
3. Upload one valid UTF-8 `.tf` file; unsupported formats and invalid content are rejected.
4. Select an ACTIVE policy containing at least one ACTIVE control.
5. Parse and normalise HCL, evaluate synchronously, aggregate outcomes and persist the scan.
6. Review findings, redacted evidence and remediation.
7. Review the risk score, highest failed severity, numerator/denominator, outcome counts and inconclusive coverage.
8. Open history and verify that scan-time snapshots preserve original settings.

## 5. Controls and lifecycle

A control is a reusable database record. A policy references controls; it never duplicates their definitions.

| Field | Contract |
|---|---|
| `id` | Surrogate primary key |
| `control_key` | Unique, immutable; `^[A-Z0-9-]{3,64}$` |
| `name`, `description` | Required text |
| `resource_types` | Non-empty, immutable list of Terraform resource types; `["*"]` only for file-scoped controls |
| `evaluator_type` | Immutable name from the explicit evaluator registry |
| `parameters_json` | Validated against the evaluator-specific Pydantic schema (Section 8) |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM` or `LOW` |
| `risk_weight` | Positive number; the weight actually used in scoring |
| `remediation` | Actionable remediation guidance |
| `status` | `ACTIVE`, `INACTIVE` or `ARCHIVED` |
| `created_at`, `updated_at` | Timestamps |

- Seed exactly ten controls and three policies idempotently at startup. Insert missing keys only; never overwrite user edits or duplicate records.
- ACTIVE controls are evaluated. INACTIVE and ARCHIVED controls are listed as skipped with reason `skipped (inactive)` or `skipped (archived)`; they never disappear silently.
- Never hard-delete a control referenced by a policy or historical scan; archive it.
- `control_key`, `evaluator_type` and `resource_types` cannot change. An update attempting to change them returns HTTP 422.
- The API never accepts Python code, raw regex patterns, shell commands or unregistered evaluator names.
- **Status transitions (controls and policies):** `PUT` may switch between `ACTIVE` and `INACTIVE`. `ARCHIVED` is set only through the archive action (controls: `POST /api/controls/{id}/archive`; policies: `PUT` with `status = ARCHIVED`) and is terminal in P0. Any other transition → 422 `INVALID_STATUS_TRANSITION`. There is no hard delete in P0.
- **Seeding associations:** policy-control associations are seeded only when the policy itself is first inserted. Restarting never re-adds a control the user removed from a seeded policy.
- **Seeding settings:** SystemSetting defaults are seeded idempotently at startup — severity default weights CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1 (Section 10) and an upload limit of 1 MB (Section 12). `MAX_UPLOAD_BYTES` from the environment takes precedence when set. Values changed through `PUT /api/settings` are never overwritten by seeding.

## 6. Policies

| Policy key | Name | Included controls |
|---|---|---|
| `AWS-PRODUCTION` | AWS Production Security Policy | All ten seeded controls |
| `AWS-BASELINE` | AWS Baseline (Development) Policy | TF-AWS-SG-SSH-OPEN, TF-AWS-SG-RDP-OPEN, TF-AWS-IAM-WILDCARD, TF-GENERIC-SECRET |
| `AWS-STORAGE` | AWS Storage Security Policy | TF-AWS-S3-PUBLIC-BLOCK, TF-AWS-S3-PUBLIC-ACL, TF-AWS-S3-ENCRYPT-INTENT, TF-AWS-EBS-ENCRYPT |

Policy fields: `id`, unique immutable `policy_key`, `name`, `description`, `status` (`ACTIVE`, `INACTIVE`, `ARCHIVED`), timestamps, many-to-many control association.

- Controls are reusable across policies; the overlap above demonstrates reuse.
- A policy with zero controls is rejected with HTTP 422 on create/update.
- ARCHIVED controls cannot be **newly** added (422 `CONTROL_ARCHIVED`). An association that already exists with a since-archived control may be kept when the policy is edited, or removed; it is reported as skipped at scan time. INACTIVE controls may be included and are reported as skipped.
- A non-ACTIVE policy, or a policy with zero ACTIVE controls, is rejected with HTTP 422 before a scan record is created.
- A complete policy/control snapshot is persisted at scan time (Section 13).

## 7. Parser, normaliser and evaluator architecture

### 7.1 Registered evaluators

| Evaluator | P0 responsibility |
|---|---|
| `attribute_match` | Compare one literal resource attribute using `equals`, `not_equals`, `in` or `not_in`; explicit `on_missing` |
| `network_exposure` | Inline `ingress` blocks on `aws_security_group`; protocol, port overlap and unrestricted IPv4/IPv6 CIDRs. Standalone rule resources observed as unsupported (INCONCLUSIVE) |
| `iam_wildcard` | Supported literal IAM policy JSON and supported literal `jsonencode` forms; Allow + Action `*` + Resource `*`. `aws_iam_role` inline policies observed as unsupported (INCONCLUSIVE) |
| `secret_pattern` | File-scoped raw-source scan using named built-in pattern sets only |
| `related_resource` | Evaluate an anchor resource and its inline/companion declarations; explicit `on_missing` |

The registry is explicit and typed. Unknown evaluator names are rejected by the API (HTTP 422) and at engine load.

### 7.2 Mandatory Phase 0 parser spike

Before designing the normaliser, run a 30-minute, timeboxed spike with the exact pinned `python-hcl2` version. Record actual parser output and observed limitations in `docs/ARCHITECTURE.md`. Test these inputs:

1. Nested `ingress` block
2. List attribute
3. `var.*` reference
4. Resource reference (`aws_s3_bucket.x.id`)
5. `jsonencode({...})` IAM policy (a candidate approach is re-parsing the inner object with `hcl2.loads("tmp = " + inner)`)
6. Heredoc policy
7. `dynamic` block
8. Conditional `count`
9. `for_each`
10. Line/metadata support, including whether `with_meta` exists
11. Upload size enforcement: confirm how FastAPI/Starlette buffers multipart bodies with the pinned versions, and confirm the chosen request-body limit (Section 12) rejects an oversized upload before multipart parsing

Do not assume parser output or source-location behaviour. If line metadata is unavailable, `source_location` is stored as null for resource results (secret results always have a line).

The normaliser converts parser output into an internal model:

```text
Resource(type, name, address, attributes, raw_block, line)
```

Evaluators consume only normalised resources and typed `Unresolved` markers, never raw parser output.

> **Sensitive in-memory data rule:** the original source and `raw_block` may exist only in memory for the duration of a scan. They must never be logged, persisted, serialised into evidence, included in exception traces or returned by any API. `raw_block` is never stored in snapshots. Secret scanning may read the in-memory source, but all outputs are allow-listed and redacted.

- Preserve unresolved `var.*`, `local.*`, `module.*`, `data.*` references, unsupported expressions and unexpanded dynamic blocks as `Unresolved`; never guess a value.
- Literal booleans and numbers are normalised to native Python types; exact conversion rules are decided in the spike and covered by parser contract tests.
- Parser errors are sanitised before logging or returning. Source snippets and parser fragments are never logged.

### 7.3 count and for_each

| Construct | Behaviour |
|---|---|
| Literal `count >= 1` | Evaluate the resource normally |
| Literal `count = 0` | Resource is not created; exclude it from evaluation |
| Non-literal `count` (e.g. `var.x ? 1 : 0`) | Existence unknown → INCONCLUSIVE for every control in scope |
| Any `for_each` | INCONCLUSIVE in P0 for every control in scope |

### 7.4 Missing versus unresolved

| Condition | Required outcome |
|---|---|
| Unresolved expression or unsupported construct prevents a safe decision | Always INCONCLUSIVE; `on_missing` does not apply |
| Attribute absent on an existing applicable resource (`attribute_match`) | Apply the control's `on_missing` |
| Inline attribute/block absent on an anchor (`related_resource`) | "Not declared inline": continue to companions. Not INCONCLUSIVE by itself |
| Neither inline declaration nor matched companion exists for an anchor | Apply the control's `on_missing` |
| Companion exists but a required attribute is absent | Check-kind rule (Section 8.5): `all_true` → FAIL; `value_in_fails` → INCONCLUSIVE. Never treated as companion absence |
| No resource of the control's scope exists in the file | NOT_APPLICABLE |

`on_missing` is mandatory for `attribute_match` and `related_resource`. It describes IaC declaration intent, not deployed cloud state. Provider defaults are not simulated; where a seeded control's `on_missing` matches a provider default, its rationale says so (Section 11.1).

### 7.5 Within-resource precedence

When one resource yields several partial results (e.g. several ingress entries, statements or declarations): any FAIL → resource FAIL; otherwise any unresolved → resource INCONCLUSIVE; otherwise PASS. Example: one ingress entry open to `0.0.0.0/0` plus another with `cidr_blocks = var.cidr` is FAIL.

## 8. Evaluator specifications and parameter schemas

### 8.1 attribute_match

```json
{
  "attribute": "publicly_accessible",
  "fail_when": { "operator": "equals", "value": true },
  "on_missing": "PASS"
}
```

- Operators: `equals`, `not_equals`, `in`, `not_in`. Optional `quantifier` for list values: `any` (default) or `all`.
- Literal value matches `fail_when` → FAIL; literal non-match → PASS; unresolved → INCONCLUSIVE; absent attribute → `on_missing`.
- Evidence: `{attribute, observed_value}` — only the configured attribute and a safe literal value; secret-bearing attributes are never exposed.

### 8.2 network_exposure

```json
{ "port": 22, "protocols": ["tcp", "6", "-1"] }
```

- Scope: inline `ingress` on `aws_security_group` only. Egress is ignored.
- An ingress entry exposes the port when all hold:
  1. protocol is in `protocols`;
  2. for protocols other than `-1`, `from_port <= port <= to_port`;
  3. at least one entry in `cidr_blocks` or `ipv6_cidr_blocks` is unrestricted.
- Protocol `-1` means all protocols and all ports, including `from_port = 0, to_port = 0`.
- "Unrestricted" is decided with Python's `ipaddress` module, parsing with `strict=False`: prefix length 0 (`0.0.0.0/0`, `::/0`, `0::/0`, `0.0.0.1/0`). No string comparison. A literal that is not a valid CIDR (e.g. `10.0.0.0/33`) makes that entry INCONCLUSIVE; it must never raise an unhandled error.
- Protocol values are compared case-insensitively as strings (`"TCP"` equals `"tcp"`; numeric `6` equals `"6"`).
- UDP-only SSH/RDP entries are PASS for these TCP controls. Ingress sourced only from `security_groups`, `prefix_list_ids` or `self` is PASS. A security group with no ingress is PASS.
- Unresolved CIDRs/ports or a `dynamic "ingress"` block → INCONCLUSIVE.
- `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule` are unsupported in P0. They are included in the network controls' `resource_types` as **observed-but-unsupported** types: the evaluator never analyses them, and each one produces an INCONCLUSIVE result attached to that rule's own address, with message "unsupported rule resource; not analysed". Consequently, a file containing only such rule resources yields INCONCLUSIVE, not NOT_APPLICABLE.
- Evidence: `{ingress_index, from_port, to_port, protocol, cidr}`.

### 8.3 iam_wildcard

```json
{
  "policy_attributes": {
    "aws_iam_policy": "policy",
    "aws_iam_role_policy": "policy",
    "aws_iam_user_policy": "policy",
    "aws_iam_group_policy": "policy"
  }
}
```

- `Statement` may be an object or a list; `Action` and `Resource` may be a string or a list.
- **Wildcard** means an `Action`/`Resource` value, or list element, exactly equal to `"*"`. Values such as `arn:aws:s3:::*` or `s3:*` are not wildcards for this control.
- FAIL only when one statement has `Effect = "Allow"` and both `Action` and `Resource` contain the wildcard.
- `Effect = "Deny"` never fails. Service wildcards such as `s3:*` are out of scope.
- `NotAction` or `NotResource` in an Allow statement → INCONCLUSIVE.
- Supported forms: literal JSON strings, and only those literal `jsonencode` forms proven in Phase 0 and covered by tests.
- Heredocs with `${...}` interpolation, `file()`, `templatefile()` and `data.aws_iam_policy_document.*` references → INCONCLUSIVE. Trust policies (`assume_role_policy`) and bucket resource policies are out of scope.
- Missing policy attribute, a literal that is not valid JSON, or a statement missing `Effect`, `Action`/`NotAction` or `Resource`/`NotResource` → INCONCLUSIVE.
- `aws_iam_role` is an **observed-but-unsupported** type for this control: a role containing an `inline_policy` block produces INCONCLUSIVE ("inline role policy not analysed"). A role without `inline_policy` produces no result for this control (its trust policy is out of scope).
- Evidence: `{statement_index, effect, action, resource}`. Never return the full policy document.

### 8.4 secret_pattern

```json
{ "pattern_sets": ["aws_access_key", "generic_password_assignment", "private_key_block"] }
```

- File-scoped: `resource_types = ["*"]`. Scans the full raw source, **including comment lines** (secrets in comments are still leaks).
- Named built-in pattern sets only. User-supplied regex is never accepted (ReDoS mitigation).
- `generic_password_assignment` matches non-empty quoted string literals assigned to names like `password`, `secret`, `token`, `api_key`. References (`var.*`, `local.*`, `data.*`, `random_password.*`), interpolated strings containing `${`, and empty strings (`""`) never match.
- Several matches on one line produce separate results; the pattern set in evidence distinguishes them.
- No match → one file-level PASS, with the caveat "No configured pattern matched. This is not proof that the file contains no secrets."
- Each match → FAIL with `resource_address = <sanitised-filename>:<line>`.
- Redaction: keep at most the first four characters of AWS access keys and replace every remaining character with `*` (e.g. `AKIA****************`); fully mask all other values (`********`). Never include the source line.
- Evidence: `{pattern_set, line, masked_value}`.

### 8.5 related_resource — anchor/companion contract

```json
{
  "anchor_type": "aws_s3_bucket",
  "inline": { "kind": "value_in_fails", "attribute": "acl", "values": ["public-read", "public-read-write"] },
  "companions": [
    { "type": "aws_s3_bucket_acl", "kind": "value_in_fails", "attribute": "acl", "values": ["public-read", "public-read-write"] }
  ],
  "on_missing": "PASS"
}
```

Each `aws_s3_bucket` is an anchor, evaluated exactly once per `related_resource` control. Companion resources are supporting evidence only and never produce standalone results for the same control. A companion that cannot be associated safely is never guessed into a relationship.

Check kinds:

| Kind | Rule |
|---|---|
| `value_in_fails` | Literal value in `values` → FAIL; other literal → PASS; unresolved → INCONCLUSIVE; required attribute missing inside an existing companion → INCONCLUSIVE |
| `all_true` | Every listed attribute must be literal `true`. Explicit `false` or a missing flag inside an existing companion → FAIL (these flags default to false). Unresolved flag → INCONCLUSIVE |
| `present` | Declaration of the inline block or a matched companion → PASS (intent declared) |

Evaluation per anchor:

1. Evaluate the inline check, if configured and declared on the anchor. If the inline attribute/block is absent, it is "not declared inline" and contributes nothing.
2. Evaluate every matched companion.
3. If neither an inline declaration nor a matched companion exists → `on_missing`.
4. Otherwise combine all declaration results with the within-resource precedence (Section 7.5): any FAIL → FAIL; otherwise any INCONCLUSIVE → INCONCLUSIVE; otherwise PASS. For `present`, any declaration → PASS.

Matching rules:

- A companion matches an anchor when its `bucket` references `aws_s3_bucket.<name>.id` or `aws_s3_bucket.<name>.bucket`, or its literal value equals the anchor's literal `bucket` name.
- **Unresolved companion reference** (e.g. `bucket = var.name`): the companion cannot be attached to any anchor as confirmed evidence. Because it could apply to any bucket in the file, every anchor for that control whose result would otherwise be PASS or come from `on_missing` becomes INCONCLUSIVE, with message "unresolved companion of type <type> may apply". An anchor that is already FAIL stays FAIL (FAIL precedence, Section 7.5).
- **Anchor without a literal name** (unresolved `bucket`, interpolated name such as `"${var.env}-logs"`, `bucket_prefix`, or no `bucket` attribute): companions can still match it by reference. It is INCONCLUSIVE only if the file contains a same-type companion with a literal bucket name that matched no anchor, because that companion could belong to it. Otherwise it is evaluated normally (including `on_missing`).
- A literal-named companion that matches no anchor, when every anchor has a literal name, targets a bucket outside the file and is ignored.
- **Companion with non-literal `count` or any `for_each`:** its existence is unknown. If it matches an anchor by reference, that anchor becomes INCONCLUSIVE unless already FAIL. If it cannot be matched, treat it as an unresolved companion reference (rule above).
- More than one same-type companion matching one anchor → INCONCLUSIVE ("conflicting configuration").
- A companion targeting a bucket not in the file is ignored.
- "Missing companion" and "missing attribute inside an existing companion" are distinct states with separate tests.
- Only legacy inline and v4+ companion forms covered by fixtures/tests are supported; all other forms are listed as unsupported in the README.

### 8.6 AWS framing limitations

- **S3 public ACL** reports a *declared* public ACL, not effective public access; Object Ownership and Block Public Access can override ACL behaviour.
- **S3 encryption intent** reports whether encryption intent is declared in IaC. Absence does not prove stored objects are unencrypted: AWS has applied SSE-S3 by default to new objects since January 2023.
- **S3 public block** reports whether bucket-level Block Public Access intent is declared in IaC. AWS has enabled Block Public Access by default on new buckets since April 2023; the finding is about explicit, reviewable intent, not effective access or account-level settings.

## 9. Outcomes, aggregation and findings

| Layer | Definition |
|---|---|
| Resource-level result | One outcome per applicable control/resource pair (per anchor for `related_resource`). File-scoped controls produce file-level results |
| Aggregate control outcome | One policy-level outcome per control, derived from its resource-level results |
| Finding | Exactly one finding per FAIL resource-level result, linked by FK to that ControlResult. No findings for PASS, INCONCLUSIVE or NOT_APPLICABLE |
| Skipped control | Separate explicit status for INACTIVE/ARCHIVED controls; not an assessment outcome |

Aggregate per control, in order:

1. Any resource FAIL → aggregate FAIL.
2. Otherwise, any INCONCLUSIVE → aggregate INCONCLUSIVE.
3. Otherwise, one or more applicable results and all PASS → aggregate PASS.
4. Otherwise (nothing in scope) → NOT_APPLICABLE.

A control with several failing resources has one aggregate FAIL for policy and risk reporting, but keeps a distinct resource-level FAIL and linked finding for each failing resource. Evidence and findings are never collapsed into one resource.

A scan containing any INCONCLUSIVE control is never presented as fully clean.

## 10. Risk score

The risk score is a **weighted failure ratio**, not a probability or certification score:

```text
score = 100 × Σ weight_used (distinct controls with aggregate FAIL)
            ÷ Σ weight_used (distinct controls with aggregate PASS or FAIL)
```

- Each control contributes at most once, however many resources fail. Affected-resource counts are shown separately.
- `weight_used` is the control's `risk_weight` snapshotted at scan time. Severity defaults only initialise a new control's weight and never override an edited weight.
- File-scoped controls (the secret scan) count like any other conclusive control.
- INCONCLUSIVE, NOT_APPLICABLE and skipped controls are excluded from numerator and denominator.
- Denominator zero → score is **N/A**, not 0. A comment-only file scores 0 when the policy includes TF-GENERIC-SECRET (its file-level PASS is conclusive); under a policy without it (e.g. AWS-STORAGE) the score is N/A.
- **Conclusive coverage** = (PASS + FAIL controls) ÷ (PASS + FAIL + INCONCLUSIVE controls), shown as "x of y applicable controls conclusively assessed". NOT_APPLICABLE and skipped controls are excluded; if y = 0, coverage is N/A.
- **Highest failed severity** is the most severe severity among aggregate-FAIL controls, or "None" when nothing failed.
- Display beside the score: numerator, denominator, included/excluded control counts, aggregate outcome counts, conclusive coverage and **highest failed severity**. Example: under AWS-PRODUCTION, SSH open with everything else passing scores 10 ÷ 64 = 16, so the CRITICAL badge must be prominent.
- Default weights: CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1. No severity floor. Exceptions are not in P0 and do not alter scoring.
- Store the exact value; display rounded to the nearest integer.

Settings (API only in P0; no Settings screen): `GET /api/settings` returns severity default weights and upload limit; `PUT /api/settings` updates them after validation. Changing defaults affects newly created controls only.

## 11. Seeded controls — exactly ten

| # | control_key | Check | Evaluator / scope | Severity / weight | on_missing |
|---|---|---|---|---|---|
| 1 | TF-AWS-SG-SSH-OPEN | TCP/22 ingress open to an unrestricted CIDR | network_exposure / aws_security_group (+ aws_security_group_rule, aws_vpc_security_group_ingress_rule observed as unsupported) | CRITICAL / 10 | N/A |
| 2 | TF-AWS-SG-RDP-OPEN | TCP/3389 ingress open to an unrestricted CIDR | network_exposure / aws_security_group (+ aws_security_group_rule, aws_vpc_security_group_ingress_rule observed as unsupported) | CRITICAL / 10 | N/A |
| 3 | TF-AWS-IAM-WILDCARD | Allow with Action `*` and Resource `*` | iam_wildcard / aws_iam_policy, aws_iam_role_policy, aws_iam_user_policy, aws_iam_group_policy (+ aws_iam_role inline_policy observed as unsupported) | CRITICAL / 10 | N/A |
| 4 | TF-GENERIC-SECRET | Hardcoded secret literal | secret_pattern / `["*"]` file scope | CRITICAL / 10 | N/A |
| 5 | TF-AWS-RDS-PUBLIC | `publicly_accessible = true` | attribute_match / aws_db_instance | HIGH / 5 | PASS |
| 6 | TF-AWS-EBS-ENCRYPT | `encrypted` is not `true` | attribute_match / aws_ebs_volume | HIGH / 5 | FAIL |
| 7 | TF-AWS-S3-PUBLIC-BLOCK | All four bucket public-access-block flags declared `true` | related_resource / aws_s3_bucket + aws_s3_bucket_public_access_block | HIGH / 5 | FAIL |
| 8 | TF-AWS-S3-PUBLIC-ACL | Declared `public-read` / `public-read-write` ACL | related_resource / aws_s3_bucket + aws_s3_bucket_acl | HIGH / 5 | PASS |
| 9 | TF-AWS-S3-ENCRYPT-INTENT | Encryption intent absent from IaC | related_resource / aws_s3_bucket + aws_s3_bucket_server_side_encryption_configuration | MEDIUM / 2 | FAIL |
| 10 | TF-AWS-CLOUDTRAIL | `enable_logging = false` | attribute_match / aws_cloudtrail | MEDIUM / 2 | PASS |

AWS-PRODUCTION total configured weight = 64. S3 versioning is deferred to P1.

### 11.1 on_missing rationale

| control_key | on_missing | Rationale (also shown in the finding/result explanation) |
|---|---|---|
| TF-AWS-RDS-PUBLIC | PASS | Public access is not requested in IaC; matches the provider default of `false` |
| TF-AWS-EBS-ENCRYPT | FAIL | Encryption intent must be declared. Account-level default EBS encryption may still apply; the explanation says so |
| TF-AWS-S3-PUBLIC-BLOCK | FAIL | Block Public Access intent must be declared; the explanation notes the AWS default since April 2023 |
| TF-AWS-S3-PUBLIC-ACL | PASS | No ACL declared means no public ACL is declared |
| TF-AWS-S3-ENCRYPT-INTENT | FAIL | Encryption intent must be declared; the explanation notes the SSE-S3 default since January 2023 |
| TF-AWS-CLOUDTRAIL | PASS | Only an explicit `enable_logging = false` is a violation; matches the provider default of `true` |

### 11.2 Exact parameters per control

| control_key | parameters_json |
|---|---|
| TF-AWS-SG-SSH-OPEN | `{"port": 22, "protocols": ["tcp", "6", "-1"]}` |
| TF-AWS-SG-RDP-OPEN | `{"port": 3389, "protocols": ["tcp", "6", "-1"]}` |
| TF-AWS-IAM-WILDCARD | `{"policy_attributes": {"aws_iam_policy": "policy", "aws_iam_role_policy": "policy", "aws_iam_user_policy": "policy", "aws_iam_group_policy": "policy"}}` |
| TF-GENERIC-SECRET | `{"pattern_sets": ["aws_access_key", "generic_password_assignment", "private_key_block"]}` |
| TF-AWS-RDS-PUBLIC | `{"attribute": "publicly_accessible", "fail_when": {"operator": "equals", "value": true}, "on_missing": "PASS"}` |
| TF-AWS-EBS-ENCRYPT | `{"attribute": "encrypted", "fail_when": {"operator": "not_equals", "value": true}, "on_missing": "FAIL"}` |
| TF-AWS-S3-PUBLIC-BLOCK | `{"anchor_type": "aws_s3_bucket", "inline": null, "companions": [{"type": "aws_s3_bucket_public_access_block", "kind": "all_true", "attributes": ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]}], "on_missing": "FAIL"}` |
| TF-AWS-S3-PUBLIC-ACL | `{"anchor_type": "aws_s3_bucket", "inline": {"kind": "value_in_fails", "attribute": "acl", "values": ["public-read", "public-read-write"]}, "companions": [{"type": "aws_s3_bucket_acl", "kind": "value_in_fails", "attribute": "acl", "values": ["public-read", "public-read-write"]}], "on_missing": "PASS"}` |
| TF-AWS-S3-ENCRYPT-INTENT | `{"anchor_type": "aws_s3_bucket", "inline": {"kind": "present", "block": "server_side_encryption_configuration"}, "companions": [{"type": "aws_s3_bucket_server_side_encryption_configuration", "kind": "present"}], "on_missing": "FAIL"}` |
| TF-AWS-CLOUDTRAIL | `{"attribute": "enable_logging", "fail_when": {"operator": "equals", "value": false}, "on_missing": "PASS"}` |

The implementation may rename parameter fields to fit the final Pydantic schemas, but must preserve these semantics and document any change in `docs/ARCHITECTURE.md`.

## 12. Upload, scan and persistence

- **Request:** `POST /api/scans` as `multipart/form-data` with fields `file` (exactly one file) and `policy_id` (integer).
- Accept exactly one `.tf` file (extension checked case-insensitively). Reject `.tf.json` and all other extensions → 422 `INVALID_EXTENSION`.
- **0-byte upload** → HTTP 422 `EMPTY_FILE`; no scan record.
- **Comment- or whitespace-only valid file** → accepted: resource controls NOT_APPLICABLE, secret scan PASS when the policy includes it; score per Section 10 (0 with the secret control, otherwise N/A).
- Require valid UTF-8 (a leading UTF-8 BOM is allowed and stripped); otherwise HTTP 422 `INVALID_ENCODING`.
- Default maximum upload size 1 MB. FastAPI/Starlette parses and spools the whole multipart body before the route handler runs, so checking inside the handler is too late. Enforce the limit on the raw request body for the upload route (for example a small ASGI middleware that counts received bytes and aborts once the limit plus a small multipart allowance is exceeded), and also re-check the decoded file size in the handler. Never rely only on `Content-Length`. Exceeding it → HTTP 422 `FILE_TOO_LARGE`. Verified in Phase 0 (spike item 11).
- `python-multipart` is a required dependency for FastAPI uploads.
- Use generated temporary filenames only if a temp file is needed; never use the uploaded filename as a filesystem path. Sanitise the filename for display. Delete temp files in a `finally` path.
- Compute SHA-256 and byte size. Persist only safe metadata (hash, size, sanitised filename) and allow-listed, redacted result data. Never persist original source or `raw_block`.
- Validation failures (extension, encoding, size, empty, invalid policy) return HTTP 422 and create no scan record.
- A file that passes validation but fails to parse creates a `FAILED` scan record and the request returns HTTP 422 `{"error": {"code": "PARSE_ERROR", "message": "<sanitised>", "scan_id": <id>}}`. The FAILED scan appears in history.
- A completed scan returns HTTP 201 with the scan summary (status, score, highest failed severity, outcome counts, coverage, scan id).
- Scans are synchronous. Status is `COMPLETED` or `FAILED`; a failed parse is never represented as a successful scan. A completed scan may contain INCONCLUSIVE results.

## 13. Snapshot and data model

### 13.1 Snapshot

Every scan's immutable `snapshot_json` preserves:

- Policy identity, name and complete definition.
- Included control definitions and parameters, with status at scan time.
- Severity and actual `weight_used` per evaluated control.
- Skipped controls and reasons.
- App version or Git commit; `python-hcl2` version; normaliser/evaluator schema version.
- Source SHA-256, byte size and sanitised filename.
- Scan status and timestamps.

It never includes raw source or `raw_block`. Full relational version-history tables are P1.

### 13.2 Entities

| Entity | Fields |
|---|---|
| SecurityControl | Section 5 fields; `resource_types` and `parameters_json` stored as JSON |
| Policy | `policy_key`, `name`, `description`, `status`, timestamps |
| PolicyControl | `policy_id` ↔ `control_id` (many-to-many) |
| Scan | `policy_id`, sanitised filename, SHA-256, byte size, `status`, `error_code`, timestamps, `risk_score`, `summary_json`, `snapshot_json` |
| ControlResult | `scan_id`, `control_key`, `resource_address`, `outcome`, `severity`, `weight_used`, `evidence_json` (allow-listed, redacted), `explanation`, `source_location`, `evaluated_at` |
| Finding | `control_result_id` (FK), `title`, `description`, `severity`, `weight_used`, `remediation`, `status` (always `OPEN` in P0) |
| SystemSetting | key/value: severity default weights, upload limit |

Each FAIL ControlResult has exactly one linked Finding. `Finding.control_result_id` has a **unique** constraint, which enforces **at most one** Finding per ControlResult; the unique constraint alone does not enforce that every FAIL result has a Finding. Therefore, the scan persistence service must also enforce this bidirectional application invariant **before the scan transaction commits**:

- Every resource-level `ControlResult` with `outcome = FAIL` has exactly one linked `Finding`.
- Every resource-level `ControlResult` with an outcome other than `FAIL` has no linked `Finding`.
- If either condition is violated, raise an integrity error and roll back the **entire scan transaction**; no partial scan results, findings or scan-completion state may remain committed.

The FAIL `ControlResult` and its `Finding` are created in the **same transaction** as all other scan results. Add a mandatory persistence test that attempts to commit a FAIL `ControlResult` without a Finding and proves the transaction is rejected/rolled back. Retain the existing duplicate-Finding test (a second Finding for one ControlResult must violate the unique constraint) and the whole-scan atomic rollback test. Aggregate control outcomes are computed deterministically from the stored results (or stored with a documented derivation).

Database setup: use SQLAlchemy `create_all` at startup (no Alembic in P0). Configure the SQLite engine with `check_same_thread=False`, because FastAPI serves requests from worker threads.

## 14. API and dashboard

### 14.1 API endpoints

| Method / endpoint | Purpose |
|---|---|
| `GET /health` | Health check |
| `GET /api/controls` | List/filter controls (name, evaluator, severity, status) |
| `POST /api/controls` | Create control (optional in P0; first cut) |
| `GET /api/controls/{id}` | Control details |
| `PUT /api/controls/{id}` | Edit allowed fields; 422 on immutable-field changes |
| `POST /api/controls/{id}/archive` | Archive a control |
| `GET /api/policies` | List policies |
| `POST /api/policies` | Create policy |
| `GET /api/policies/{id}` | Policy details with controls |
| `PUT /api/policies/{id}` | Update policy |
| `POST /api/scans` | Upload one `.tf`, select policy, run synchronously, return result |
| `GET /api/scans` | Scan history |
| `GET /api/scans/{id}` | Scan summary, aggregate outcomes, resource-level results and snapshot |
| `GET /api/scans/{id}/findings` | Findings for a scan |
| `GET /api/settings` | Read settings |
| `PUT /api/settings` | Update settings |

- All inputs validated with Pydantic v2.
- One structured error shape everywhere: `{"error": {"code": "...", "message": "..."}}` (plus `scan_id` for `PARSE_ERROR`). Never return raw exception text.
- FastAPI's default validation response (`{"detail": [...]}`) must not leak through: register exception handlers for `RequestValidationError`, `HTTPException` and unhandled exceptions that map into the shape above (`VALIDATION_ERROR` / `INTERNAL_ERROR`, HTTP 500 with a generic message). Test this.
- Scan history is returned newest first; no pagination in P0.

Error-code catalogue:

| Code | HTTP | When |
|---|---|---|
| `VALIDATION_ERROR` | 422 | Generic request/body validation failure |
| `UNKNOWN_EVALUATOR` | 422 | `evaluator_type` not in the registry |
| `INVALID_PARAMETERS` | 422 | `parameters_json` fails the evaluator schema |
| `IMMUTABLE_FIELD` | 422 | Attempt to change `control_key`, `policy_key`, `evaluator_type` or `resource_types` |
| `INVALID_STATUS_TRANSITION` | 422 | Status change not allowed (Section 5) |
| `CONTROL_ARCHIVED` | 422 | Newly adding an ARCHIVED control to a policy |
| `POLICY_EMPTY` | 422 | Policy saved with zero controls |
| `POLICY_NOT_ACTIVE` | 422 | Scan requested with a non-ACTIVE policy |
| `POLICY_NO_ACTIVE_CONTROLS` | 422 | Scan requested with a policy that has no ACTIVE controls |
| `INVALID_EXTENSION` | 422 | Upload is not `.tf` |
| `EMPTY_FILE` | 422 | 0-byte upload |
| `INVALID_ENCODING` | 422 | Upload is not valid UTF-8 |
| `FILE_TOO_LARGE` | 422 | Upload exceeds the limit |
| `PARSE_ERROR` | 422 | Valid upload that could not be parsed; FAILED scan created |
| `NOT_FOUND` | 404 | Unknown control, policy or scan ID |
| `INTERNAL_ERROR` | 500 | Unexpected error; generic message only |
- FastAPI `/docs` must be available for the demo.
- Bind API and dashboard to `127.0.0.1` by default.

### 14.2 Dashboard screens

1. **Dashboard:** latest scan, policy, timestamp, risk score or N/A, highest failed severity, outcome counts, skipped count and coverage.
2. **Controls:** list, filter, view and edit (metadata plus a JSON parameters textarea showing validation errors); archive with clear status.
3. **Policies:** list, create/edit, associate controls.
4. **New Scan:** upload `.tf`, select an ACTIVE policy, run.
5. **Results:** aggregate control outcomes, resource-level results, findings, redacted evidence, remediation, inconclusive reasons and score explanation (formula, numerator, denominator, exclusions).
6. **History:** scan list and detail with saved snapshot.

There is no Settings screen in P0. The dashboard reads `API_BASE_URL` from the environment and communicates only through FastAPI. An architecture test scans `dashboard/` and fails if it imports `sqlalchemy`, `app.models`, `app.core.database` or any backend session module.

## 15. Security and threat model

| Threat | Required mitigation |
|---|---|
| Untrusted Terraform / parser input | Never executed; size limit; sanitised parser errors; pinned parser; parser contract tests |
| Secrets in source | Never logged or persisted; redaction at evaluator level and at the global serialisation boundary; tests inspect logs, evidence, API responses and DB rows |
| `raw_block`/source leakage | In-memory only; excluded from logs, persistence, API, snapshots and exceptions |
| ReDoS | Named built-in pattern sets; no user regex |
| Oversized uploads | Chunked size enforcement; rejected before full buffering |
| Path traversal | Generated temp names; sanitised display filename; no user-controlled paths |
| Unauthenticated service | Local single-user only; bound to localhost; no-auth posture documented; never exposed publicly |
| Malformed control parameters | Strict evaluator registry and Pydantic schemas |

## 16. Tests and fixtures

### 16.1 Fixtures (`tests/fixtures/`)

- `secure.tf`: every seeded control PASS where applicable.
- `insecure.tf`: every seeded control FAIL at least once.
- `ambiguous.tf`: `var.*` references, conditional `count`, `for_each`, `dynamic "ingress"`, an unsupported `jsonencode` form, an `aws_security_group_rule`, and a `data.aws_iam_policy_document` reference.
- `expected_results.json`: expected outcome per control/resource for each fixture (golden file).

Fixture secrets must use AWS's documented example values (e.g. `AKIAIOSFODNN7EXAMPLE`) or obviously fake strings, so GitHub push protection and secret scanning are not triggered. The README notes this.

### 16.2 Required tests

- Golden-file results match `expected_results.json` for all three fixtures.
- **Every row of Appendix A is covered by at least one test** (fixture-based or unit). The test name or docstring references the row ID (e.g. `N12`).
- Error handling: every code in the Section 14.1 catalogue is produced by at least one test, and no response body contains `"detail"` or a stack trace.
- PASS and FAIL for every seeded control; INCONCLUSIVE, NOT_APPLICABLE and skipped cases.
- Network: IPv4/IPv6 unrestricted CIDRs (including `0::/0`), protocol `-1` with ports 0/0, numeric `"6"`, UDP-only PASS, SG-reference-only PASS, ignored egress, unsupported rule resources, within-resource precedence (open + unresolved = FAIL).
- IAM: Allow/Deny; object/list Statement/Action/Resource; `arn:...:*` and `s3:*` not treated as wildcards; `NotAction`; unsupported forms.
- S3: matching by `.id`, `.bucket` and literal name; legacy inline and v4+ forms; no inline attribute + no companion → `on_missing` (not INCONCLUSIVE); inline and companion both declared; each of four flags false and missing; missing companion vs missing attribute; conflicting companions; an unresolved companion reference turns otherwise-PASS/`on_missing` anchors INCONCLUSIVE while a FAIL anchor stays FAIL.
- Network: a file containing only an `aws_security_group_rule` yields INCONCLUSIVE, not NOT_APPLICABLE.
- Findings: inserting a second Finding for the same ControlResult violates the unique constraint; attempting to commit a FAIL ControlResult without exactly one Finding is rejected; either integrity violation rolls back the whole scan write with no partial results.
- Secrets: each pattern set matches; references don't match; comment-line match; no-match PASS; line references; redaction format.
- `on_missing` for every applicable seeded control; unresolved always INCONCLUSIVE.
- `count`: literal 1, literal 0 (excluded), conditional (INCONCLUSIVE). `for_each` unresolved test is mandatory.
- Uploads: 0-byte rejected, comment-only accepted with score 0, invalid UTF-8, `.tf.json`, oversized, parse failure (FAILED scan, sanitised error).
- Risk: formula, distinct-control counting, `weight_used`, exclusions, denominator zero (N/A).
- Snapshots and historical interpretation after a control edit; lifecycle rules; idempotent seeding of controls, policies and settings (including preserved settings changes); `GET`/`PUT /api/settings`.
- **Test isolation:** every test run uses its own temporary SQLite database (a pytest fixture overrides `DATABASE_URL` and the FastAPI database dependency). Tests never read or write the application's database file; a test proves this.
- API-only dashboard architecture test; parser contract tests for the pinned version.
- No secret or source text appears in logs (`caplog`), evidence, API responses or DB rows.

Tests are never removed, skipped or weakened to meet the time target. P0 CI (GitHub Actions) runs the project's own test suite only.

## 17. Priorities, timeline and cut line

| Priority | Scope |
|---|---|
| P0 | Parser spike and normaliser; ten controls and three policies; five evaluators; one-file synchronous scan; four outcomes; findings, redaction, risk and snapshots; fixtures and tests; dashboard; README, docs, prompts.md; GitHub Actions test workflow; deck and submission evidence |
| P1 | S3 versioning control; scan comparison; Checkov differential testing; ZIP/multi-file; CloudFormation; exceptions; full version tables; standalone SG rule resources, `aws_iam_policy_document`, trust/bucket policies; richer reporting |
| P2 | CLI gate; CI scanning of external repos; Docker; multi-user/RBAC; additional providers/IaC formats; cloud inventory |

Suggested phase order:

1. Phase 0: parser spike and architecture recorded in `docs/ARCHITECTURE.md`.
2. Phase 1: repo skeleton, pinned dependencies, configuration, and the GitHub Actions test workflow (it runs when the history is pushed at the end).
3. Normaliser and parser contract tests.
4. Models, seed data, control/policy services and API.
5. Evaluators one at a time, each with unit tests.
6. Scan pipeline: upload validation, aggregation, scoring, snapshot, findings.
7. Fixtures and golden tests.
8. Streamlit dashboard.
9. Hardening, architecture test, README, screenshots.
10. Presentation deck, final audit, `v1.0.0` tag and push to GitHub.

Each phase ends with one or more local commits on `main`, made only after the full test suite passes. The complete history is pushed to https://github.com/shafitechx/enterprise_security_guardrail_auditor once at the end, after which the GitHub Actions workflow runs on the pushed code.

Run the full test suite at the end of every phase.

Time target (challenge brief): MVP goal 4–6 hours; maximum window 16 hours. If the 4–6 hour goal is at risk, cut in this order:

1. Create-control UI and `POST /api/controls`.
2. Simplify history to a basic list/detail view.
3. Reduce dashboard polish.

Never cut: four outcomes, parser safety, redaction, risk correctness, golden tests, API boundary.

## 18. Repository structure

```text
guardrail/
├── app/
│   ├── main.py
│   ├── api/routes/            # controls, policies, scans, settings, health
│   ├── core/                  # config, database, errors, logging
│   ├── models/                # SQLAlchemy models
│   ├── schemas/               # Pydantic API schemas + evaluator parameter schemas
│   ├── services/              # controls, policies, scans, risk, snapshot
│   ├── engine/
│   │   ├── parser.py          # python-hcl2 wrapper, sanitised errors
│   │   ├── normalizer.py      # Resource model, Unresolved marker
│   │   ├── registry.py        # explicit evaluator registry
│   │   ├── aggregation.py
│   │   ├── redaction.py
│   │   └── evaluators/        # attribute_match, network_exposure, iam_wildcard, secret_pattern, related_resource
│   └── seed/
├── dashboard/
│   └── app.py
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── architecture/
│   └── fixtures/              # secure.tf, insecure.tf, ambiguous.tf, expected_results.json
├── docs/
│   ├── REQUIREMENTS.md
│   ├── ARCHITECTURE.md
│   └── screenshots/
├── .github/workflows/tests.yml
├── prompts.md
├── README.md
├── requirements.txt           # exact pinned versions, including python-multipart
├── .env.example               # API_BASE_URL, DATABASE_URL, MAX_UPLOAD_BYTES
├── .gitignore                 # uploads/, *.db, .env, __pycache__/, .pytest_cache/
└── Makefile                   # install, api, dashboard, test
```

Reasonable adjustments are allowed if responsibilities are preserved and documented.

## 19. Submission deliverables and transparency

- Public GitHub repository with code, tests, fixtures and documentation; excludes `.env`, credentials, uploads and local DB.
- README: purpose, features, architecture diagram (Mermaid), setup, run commands, supported and unsupported resource forms, limitations, screenshots, local-only/no-auth warning, fake-fixture-secret note.
- `docs/ARCHITECTURE.md`: implemented architecture, parser spike results, normalised model, evaluator registry, parameter schemas, data flow and decisions.
- Tagle Tag summary from the completed assessment.
- Actual test command output and GitHub Actions run; no fabricated green status or screenshots.
- AI-generated presentation: problem, workflow, architecture, evaluators, four outcomes, risk formula, demo, limitations, AI orchestration approach and future work.
- `prompts.md` with the real start timestamp and the actual chronological prompts.
- Cleanup statement reporting resources actually created and deleted. If none: "No cloud resources or accounts were created for this project."

> **AI transparency statement:** Requirements and project scoping were drafted with AI assistance before implementation. Claude Code is the single tool for application implementation, debugging, tests and implementation documentation. Do not claim that Claude Code authored the earlier scoping work.

## 20. Demo walkthrough

1. Show FastAPI `/docs` and `/health`.
2. Show the ten seeded controls and three policies; demonstrate control reuse.
3. Open a control and show evaluator, severity, weight, parameters and remediation.
4. Scan `insecure.tf` with AWS-PRODUCTION; explain the score, highest failed severity and resource-level findings.
5. Open a finding with masked secret evidence; then a network finding with ingress evidence and no raw source.
6. Scan `ambiguous.tf`; show INCONCLUSIVE results instead of guessed PASS results.
7. Scan `secure.tf`; show zero FAIL results where applicable.
8. Edit a control weight, then revisit an earlier scan to show snapshot integrity.
9. Show the actual test output and the CI run.

## 21. Acceptance checklist

- [ ] API and dashboard start using documented commands; `/health` and `/docs` work.
- [ ] SQLite initialises; exactly ten controls and three policies seed idempotently.
- [ ] Controls list/filter/edit/archive; immutable fields rejected; policies create/edit/reuse controls.
- [ ] Zero-control, non-ACTIVE and all-inactive policies rejected before scan creation.
- [ ] One valid `.tf` accepted; 0-byte, invalid UTF-8, `.tf.json` and oversized uploads rejected with structured 422 errors.
- [ ] Uploaded Terraform is never executed; source and `raw_block` are never persisted or logged.
- [ ] Every control/resource pair has one of four outcomes; skipped controls explicit.
- [ ] Unresolved always INCONCLUSIVE; missing follows Section 7.4; inline absence falls through to companions.
- [ ] Only FAIL resource-level results create linked findings; evidence is allow-listed and redacted.
- [ ] Network, IAM, S3, secret, count/for_each edge cases covered by tests.
- [ ] Risk uses distinct aggregate controls and snapshotted weights; N/A on zero denominator; highest failed severity and coverage shown.
- [ ] Snapshots preserve historical interpretation after control edits.
- [ ] Every Appendix A row is covered by a test; every error code in the catalogue is produced by a test; no response contains FastAPI's default `detail` shape.
- [ ] Oversized uploads are rejected before multipart parsing (verified in Phase 0).
- [ ] Golden, parser contract, architecture, security and other tests pass locally and in CI.
- [ ] README documents setup, limitations, supported/unsupported forms and local-only no-auth posture.
- [ ] Actual prompts, Tagle Tag, deck, test evidence and cleanup statement are ready.

## 22. Known limitations

- One-file static analysis is not a full Terraform project or deployed-cloud assessment.
- Variables, modules, dynamic expressions, `for_each` and provider defaults may remain unresolved.
- IAM scope is limited to supported literal policy forms; trust/resource policies, service wildcards, role inline policies and managed-policy attachments (e.g. `AdministratorAccess`) are not analysed.
- Related resource types not listed in a control's scope (e.g. `aws_rds_cluster_instance`, launch-template volumes) are not covered; the README lists them.
- Network scope is inline `aws_security_group` ingress only.
- Cross-resource checks require resolvable in-file relationships.
- S3 findings describe declared IaC intent, not effective bucket state.
- Secret scanning can produce false positives and cannot guarantee detection of every secret.
- Risk is a weighted failure ratio, not a probability or certification; read it with highest failed severity and coverage.
- No authentication; local single-user demonstration only. Ten controls are not comprehensive compliance coverage.

## 23. Instructions to the AI coding agent

1. Read this document fully before writing anything.
2. Produce `docs/ARCHITECTURE.md` with the architecture, Phase 0 spike plan, dependency-ordered work plan and risks. Do not write application code until it is approved.
3. Run the Phase 0 spike before designing the normaliser; record actual parser output.
4. Implement the normaliser boundary before any evaluator.
5. Keep evaluator logic in tested Python code and configuration in validated database records.
6. Prefer INCONCLUSIVE over assumptions. Never claim Terraform/provider semantics that are not implemented and tested.
7. Never execute uploaded files or expose secrets or source in evidence, errors or logs.
8. Preserve API-only dashboard access and enforce it with the architecture test.
9. Build in phases and run the full test suite after each phase.
10. Do not silently change scope; propose changes with their time impact first.
11. Record the real start timestamp in `prompts.md` once; report elapsed time computed from the system clock in every response.
12. Update `prompts.md` with the exact prompt after every interaction.
13. Never invent test results, screenshots, compliance coverage, cloud cleanup or deployment status.

## 24. Definition of done

P0 is complete only when a local user can manage the seeded controls, compose an active policy, upload one valid UTF-8 `.tf` file, run a synchronous static assessment through FastAPI, inspect resource-level four-state outcomes and skipped controls, review redacted findings and remediation, understand a risk score based on snapshotted per-control weights together with the highest failed severity, and revisit the scan with its reproducibility metadata — and every item in Section 21 is checked with actual evidence.

A reliable, transparent scanner is more valuable than a larger number of shallow checks: a FAIL is backed by evidence, a PASS is conclusive, uncertainty is labelled INCONCLUSIVE, and non-applicability is never mistaken for success.

## Appendix A — Decision table (verified scenarios)

Each row is a concrete input traced through the rules above. It has exactly one expected outcome. Claude Code uses these rows as the source for fixtures, `expected_results.json` and unit tests; every row must be covered by a test (Section 16.2). Unless stated, network rows use TF-AWS-SG-SSH-OPEN and port 22.

### A.1 Network exposure

| ID | Input | Expected | Rule |
|---|---|---|---|
| N1 | Ingress `tcp` 22–22, `cidr_blocks = ["0.0.0.0/0"]` | FAIL | 8.2 |
| N2 | Ingress `tcp` 22–22, `ipv6_cidr_blocks = ["::/0"]` | FAIL | 8.2 |
| N3 | Ingress `tcp` 0–65535, `0.0.0.0/0` | FAIL | 8.2 (port overlap) |
| N4 | Ingress `protocol = "-1"`, 0–0, `0.0.0.0/0` | FAIL | 8.2 (all ports) |
| N5 | Ingress `protocol = "6"`, 22–22, `0.0.0.0/0` | FAIL | 8.2 |
| N6 | Ingress `protocol = "TCP"` (uppercase), 22–22, `0.0.0.0/0` | FAIL | 8.2 (case-insensitive) |
| N7 | Ingress `udp` 22–22, `0.0.0.0/0` | PASS | 8.2 |
| N8 | Ingress `tcp` 22–22, `10.0.0.0/8` | PASS | 8.2 |
| N9 | Ingress `tcp` 22–22, `security_groups` only | PASS | 8.2 |
| N10 | Security group with no ingress | PASS | 8.2 |
| N11 | Only egress `tcp` 22 to `0.0.0.0/0` | PASS | 8.2 (egress ignored) |
| N12 | Ingress `tcp` 80–80, `0.0.0.0/0` | PASS | 8.2 |
| N13 | Ingress `tcp` 22, `cidr_blocks = var.allowed` | INCONCLUSIVE | 7.4 |
| N14 | Entry 1 open 22 to `0.0.0.0/0`; entry 2 `cidr_blocks = var.x` | FAIL | 7.5 |
| N15 | `dynamic "ingress"` block | INCONCLUSIVE | 8.2 |
| N16 | Ingress `tcp` 22, `cidr_blocks = ["10.0.0.0/33"]` | INCONCLUSIVE | 8.2 (invalid CIDR) |
| N17 | Ingress `tcp` 22, `cidr_blocks = ["0.0.0.1/0"]` | FAIL | 8.2 (`strict=False`) |
| N18 | File contains only an `aws_security_group_rule` | INCONCLUSIVE (rule address) | 8.2 |
| N19 | Passing security group plus an `aws_vpc_security_group_ingress_rule` | SG PASS, rule INCONCLUSIVE → aggregate INCONCLUSIVE | 8.2, 9 |
| N20 | Security group with `for_each` | INCONCLUSIVE | 7.3 |
| N21 | No security group or rule resources | NOT_APPLICABLE | 9 |
| N22 | RDP control, ingress `tcp` 3389, `0.0.0.0/0` | FAIL (RDP); PASS (SSH) | 8.2 |

### A.2 IAM wildcard

| ID | Input | Expected | Rule |
|---|---|---|---|
| I1 | Allow, `Action "*"`, `Resource "*"` | FAIL | 8.3 |
| I2 | Deny, `Action "*"`, `Resource "*"` | PASS | 8.3 |
| I3 | Allow, `Action ["s3:GetObject", "*"]`, `Resource "*"` | FAIL | 8.3 (list element) |
| I4 | Allow, `Action "s3:*"`, `Resource "*"` | PASS | 8.3 (service wildcard out of scope) |
| I5 | Allow, `Action "*"`, `Resource "arn:aws:s3:::b/*"` | PASS | 8.3 |
| I6 | `Statement` as a single object, Allow `*`/`*` | FAIL | 8.3 |
| I7 | Two statements: Allow `*`/`*` and Deny `*`/`*` | FAIL | 7.5 |
| I8 | Allow with `NotAction` | INCONCLUSIVE | 8.3 |
| I9 | `policy = data.aws_iam_policy_document.x.json` | INCONCLUSIVE | 8.3 |
| I10 | Heredoc policy containing `${var.bucket}` | INCONCLUSIVE | 8.3 |
| I11 | Literal policy string that is not valid JSON | INCONCLUSIVE | 8.3 |
| I12 | Statement missing `Effect` | INCONCLUSIVE | 8.3 |
| I13 | Supported literal `jsonencode` form, Allow `*`/`*` | FAIL | 8.3 (form proven in Phase 0) |
| I14 | `aws_iam_role` with `inline_policy` block | INCONCLUSIVE | 8.3 |
| I15 | `aws_iam_role` without `inline_policy`, no other IAM policy resources | NOT_APPLICABLE | 8.3, 9 |

### A.3 Secret pattern

| ID | Input | Expected | Rule |
|---|---|---|---|
| S1 | `access_key = "AKIAIOSFODNN7EXAMPLE"` | FAIL, masked `AKIA****************` | 8.4 |
| S2 | `password = "hunter2-fake"` | FAIL, masked `********` | 8.4 |
| S3 | `password = var.db_password` | PASS (no match) | 8.4 |
| S4 | `password = "${var.db_password}"` | PASS (no match) | 8.4 |
| S5 | `password = ""` | PASS (no match) | 8.4 |
| S6 | Fake key inside a `#` comment | FAIL | 8.4 |
| S7 | `-----BEGIN RSA PRIVATE KEY-----` block | FAIL | 8.4 |
| S8 | Two matches on one line | Two FAIL results, same `file:line` | 8.4 |
| S9 | No pattern anywhere | One file-level PASS with caveat | 8.4 |
| S10 | Any FAIL | Source line and raw value absent from evidence, API, DB rows and logs | 8.4, 15 |

### A.4 Attribute match

| ID | Input | Expected | Rule |
|---|---|---|---|
| A1 | RDS `publicly_accessible = true` | FAIL | 8.1 |
| A2 | RDS `publicly_accessible = false` | PASS | 8.1 |
| A3 | RDS attribute absent | PASS (`on_missing`) | 11.1 |
| A4 | RDS `publicly_accessible = var.public` | INCONCLUSIVE | 7.4 |
| A5 | EBS `encrypted = true` | PASS | 8.1 |
| A6 | EBS `encrypted = false` | FAIL | 8.1 |
| A7 | EBS attribute absent | FAIL (`on_missing`) | 11.1 |
| A8 | CloudTrail `enable_logging = false` | FAIL | 8.1 |
| A9 | CloudTrail attribute absent | PASS (`on_missing`) | 11.1 |
| A10 | Only RDS resource has literal `count = 0` | NOT_APPLICABLE (resource excluded) | 7.3 |
| A11 | RDS with literal `count = 1`, public `true` | FAIL | 7.3 |
| A12 | RDS with `count = var.create ? 1 : 0` | INCONCLUSIVE | 7.3 |
| A13 | RDS with `for_each` | INCONCLUSIVE | 7.3 |
| A14 | RDS secret `password = "..."` present, public `false` | RDS PASS; evidence contains only `publicly_accessible`; the password produces a separate secret FAIL | 8.1, 8.4 |

### A.5 S3 related resources

| ID | Control | Input | Expected | Rule |
|---|---|---|---|---|
| B1 | PUBLIC-BLOCK | Bucket, no public-access-block companion | FAIL (`on_missing`) | 8.5 |
| B2 | PUBLIC-BLOCK | Companion via `aws_s3_bucket.b.id`, all four flags `true` | PASS | 8.5 |
| B3 | PUBLIC-BLOCK | Companion via `.bucket` reference, one flag `false` | FAIL | 8.5 |
| B4 | PUBLIC-BLOCK | Companion with one flag omitted | FAIL | 8.5 (`all_true`) |
| B5 | PUBLIC-BLOCK | One flag `= var.x`, others `true` | INCONCLUSIVE | 8.5 |
| B6 | PUBLIC-BLOCK | Companion matched by identical literal bucket name, all `true` | PASS | 8.5 |
| B7 | PUBLIC-BLOCK | Two companions match the same bucket | INCONCLUSIVE | 8.5 |
| B8 | PUBLIC-BLOCK | Companion `bucket = var.name`; bucket X has no companion | X INCONCLUSIVE | 8.5 |
| B9 | PUBLIC-BLOCK | Same as B8, but bucket Y has a matched companion with a flag `false` | Y FAIL (FAIL precedence) | 8.5, 7.5 |
| B10 | PUBLIC-BLOCK | Bucket `bucket = "${var.env}-logs"`, no companions in file | FAIL (`on_missing`) | 8.5 |
| B11 | PUBLIC-BLOCK | Bucket with interpolated name + companion with literal name matching no anchor | INCONCLUSIVE | 8.5 |
| B12 | PUBLIC-BLOCK | Companion references `aws_s3_bucket.other.id` (not in file) | Ignored; anchor follows its own rules | 8.5 |
| B13 | PUBLIC-BLOCK | Companion with `count = var.x ? 1 : 0` matched to bucket | INCONCLUSIVE | 8.5 |
| B14 | PUBLIC-BLOCK | Only a companion, no bucket in file | NOT_APPLICABLE | 9 |
| B15 | PUBLIC-ACL | Inline `acl = "public-read"` | FAIL | 8.5 |
| B16 | PUBLIC-ACL | No inline `acl`, no ACL companion | PASS (`on_missing`) | 8.5, 11.1 |
| B17 | PUBLIC-ACL | Companion `aws_s3_bucket_acl` with `acl = "private"` | PASS | 8.5 |
| B18 | PUBLIC-ACL | Companion uses `access_control_policy` (no `acl`) | INCONCLUSIVE | 8.5 (`value_in_fails`) |
| B19 | PUBLIC-ACL | Inline `acl = "private"` + companion `acl = "public-read-write"` | FAIL | 8.5 step 4 |
| B20 | ENCRYPT-INTENT | Inline `server_side_encryption_configuration {}` | PASS | 8.5 (`present`) |
| B21 | ENCRYPT-INTENT | Separate SSE configuration companion | PASS | 8.5 |
| B22 | ENCRYPT-INTENT | Neither declared | FAIL (`on_missing`) | 8.5, 11.1 |
| B23 | Any S3 control | Three buckets, two failing | Aggregate FAIL counted once in score; two findings | 9, 10 |

### A.6 Uploads, scans and scoring

| ID | Input | Expected | Rule |
|---|---|---|---|
| U1 | 0-byte `.tf` | 422 `EMPTY_FILE`, no scan record | 12 |
| U2 | Comment-only `.tf` with AWS-PRODUCTION | COMPLETED; secret PASS; others NOT_APPLICABLE; score 0; coverage "1 of 1" | 10, 12 |
| U3 | Comment-only `.tf` with AWS-STORAGE | COMPLETED; all NOT_APPLICABLE; score N/A; coverage N/A | 10, 12 |
| U4 | `main.tf.json` | 422 `INVALID_EXTENSION` | 12 |
| U5 | `MAIN.TF` | Accepted | 12 (case-insensitive) |
| U6 | Latin-1 bytes | 422 `INVALID_ENCODING` | 12 |
| U7 | UTF-8 with BOM | Accepted, BOM stripped | 12 |
| U8 | 1 MB + 1 byte | 422 `FILE_TOO_LARGE` before multipart parsing | 12 |
| U9 | Valid UTF-8 with HCL syntax error | 422 `PARSE_ERROR` with `scan_id`; FAILED scan in history; no source snippet in message | 12 |
| U10 | Inactive policy | 422 `POLICY_NOT_ACTIVE`, no scan record | 6 |
| U11 | Policy whose controls are all INACTIVE | 422 `POLICY_NO_ACTIVE_CONTROLS`, no scan record | 6 |
| U12 | Unknown policy ID | 404 `NOT_FOUND` | 14.1 |
| R1 | AWS-PRODUCTION, SSH FAIL, all other nine conclusively PASS | Score 10/64 = 15.6 → 16; highest failed severity CRITICAL | 10 |
| R2 | SSH fails on three security groups | SSH counted once; three findings; affected resources = 3 | 9, 10 |
| R3 | All applicable controls INCONCLUSIVE | Score N/A; coverage "0 of y" | 10 |
| R4 | No FAIL anywhere | Highest failed severity "None" | 10 |
| R5 | Scan, then edit SSH weight 10 → 20 | Old scan still shows `weight_used` 10 and its original score | 10, 13 |
| R6 | Policy includes one INACTIVE control | Reported as skipped; excluded from score and coverage | 5, 10 |

### A.7 Lifecycle and API

| ID | Input | Expected | Rule |
|---|---|---|---|
| L1 | `PUT` control changing `evaluator_type` | 422 `IMMUTABLE_FIELD` | 5 |
| L2 | `PUT` control with an unregistered evaluator | 422 `UNKNOWN_EVALUATOR` | 7.1 |
| L3 | `PUT` control with invalid `parameters_json` | 422 `INVALID_PARAMETERS` | 5 |
| L4 | Newly add an ARCHIVED control to a policy | 422 `CONTROL_ARCHIVED` | 6 |
| L5 | Rename a policy that already contains a since-archived control | Accepted; control reported skipped at scan | 6 |
| L6 | Archived control → `PUT status ACTIVE` | 422 `INVALID_STATUS_TRANSITION` | 5 |
| L7 | Save a policy with zero controls | 422 `POLICY_EMPTY` | 6 |
| L8 | Restart the app twice | Still 10 controls, 3 policies; user edits and removed associations preserved | 5 |
| L9 | Malformed JSON request body | 422 `VALIDATION_ERROR` in the standard shape, no `detail` key | 14.1 |
| L10 | Dashboard source imports `sqlalchemy` | Architecture test fails | 14.2 |
| L11 | Fresh start | Settings contain CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1 and a 1 MB upload limit | 5, 10, 12 |
| L12 | `PUT /api/settings` sets HIGH to 6, then restart | HIGH is still 6; existing controls keep their `risk_weight`; a newly created HIGH control defaults to 6 | 5, 10 |
| L13 | Full test suite run | Application database file unchanged (no rows added by tests) | 16.2 |
