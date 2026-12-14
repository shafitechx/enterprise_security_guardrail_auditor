---
marp: true
theme: default
paginate: true
size: 16:9
title: GuardRail — Enterprise Security Guardrail Auditor
---

<!--
style: |
  section.table-22 table { font-size: 22px; }
  section.table-21 table { font-size: 21px; }
  section.table-19 table { font-size: 19px; }
  section.text-23 { font-size: 23px; }
-->

<!-- Every figure in this deck comes from the repository: docs/REQUIREMENTS.md, docs/ARCHITECTURE.md,
docs/APPENDIX_A_COVERAGE.md, docs/evidence/, prompts.md and git log. Nothing is estimated. -->

# GuardRail: Enterprise Security Guardrail Auditor

**Problem:** a Terraform file can declare an internet-open SSH port, an `Action "*"` IAM policy or a hard-coded key long before anything is deployed. Teams need a reviewable, configurable check of that **declared intent** that shows what it could *not* decide instead of quietly calling it safe.

**GuardRail:** a local, API-first Python tool. It statically analyses **one uploaded `.tf` file** against a configurable policy, reports PASS / FAIL / INCONCLUSIVE / NOT_APPLICABLE, creates evidence-backed findings and an explainable risk score, and keeps an immutable snapshot of every scan.

FastAPI · SQLAlchemy + SQLite · python-hcl2 8.2.0 · Pydantic v2 · Streamlit · pytest

---

<!-- _class: table-22 -->

# Scope and non-goals

| In scope (P0) | Explicit non-goals |
|---|---|
| 10 reusable controls, 3 starter policies (AWS-PRODUCTION, AWS-BASELINE, AWS-STORAGE), managed as data via API and dashboard | Cloud credentials, live inventory, deployment, automatic remediation |
| Exactly one UTF-8 `.tf` upload (1 MiB default limit) → synchronous static assessment | `terraform init/plan/apply`, providers, modules, shell commands: **the upload is never executed** |
| Per-resource results, findings, risk score, snapshots, history | Full Terraform evaluation, module resolution, provider-default simulation |
| Six-screen Streamlit dashboard that calls the backend **only** over HTTP | ZIP/multi-file, CloudFormation, SSO/RBAC, multi-tenancy, **no compliance-framework certification** |

---

# Architecture

```text
Browser ─► Streamlit dashboard 127.0.0.1:8501 ─ HTTP JSON only ─┐
Browser ─► Swagger UI /docs ────────────────────────────────────┤
                                                                ▼
FastAPI 127.0.0.1:8000: UploadLimitMiddleware ► routes ► services ◄─► SQLite
                                                           │
Engine (pure: no DB, no FastAPI, never logs its input):    ▼
  parser.py ► normalizer.py ► registry + 5 evaluators ► redaction
                                    ► aggregation.py ► risk.py
```

---

# Architecture principles

- **Hybrid model:** evaluator logic is reviewed, tested Python code; controls (parameters, severity, weight, remediation) and policies are **data** in SQLite. Configurable, with no arbitrary code execution.
- **Explicit, typed evaluator registry:** unknown evaluator names are rejected with HTTP 422.
- **API boundary:** an architecture test fails if `dashboard/` imports SQLAlchemy, the models or a DB session.
- **Local only:** both servers bind to 127.0.0.1; there is no authentication, so it is local single-user only.

---

<!-- _class: table-19 -->

# Parser and normaliser

| Step | Verified behaviour |
|---|---|
| Phase 0 spike | 11 mandatory items run against the pinned `python-hcl2==8.2.0` before any design: observed, not assumed |
| Line numbers | `with_meta` is a no-op in 8.2.0 → a second `parses_to_tree` pass (`line=None` when ambiguous) |
| `jsonencode({...})` | IAM policy re-parsed into a document; anything else → `Unresolved("expression")` |
| Upload size | an oversized upload is rejected **before** multipart parsing (`422 FILE_TOO_LARGE`) |
| Normalised model | `Resource(type, name, address, attributes, raw_block, line, existence, existence_reason)`; evaluators never see raw parser output |
| `Unresolved(reason)` | reason: `reference` · `interpolation` · `expression` · `null` · `dynamic_block` · `unsupported`. `var.*`, `local.*`, `module.*`, `data.*`, interpolations, `dynamic` blocks: **never guessed** |
| `count` / `for_each` | `count = 0` → dropped; non-literal `count` or any `for_each` → existence unknown → INCONCLUSIVE |
| `raw_block` | lives in memory only (`repr=False`): never logged, stored, returned or put in a snapshot |

---

<!-- _class: table-21 -->

# The five evaluators

| Evaluator | Decides | Seeded controls |
|---|---|---|
| `attribute_match` | one literal attribute: `equals`/`not_equals`/`in`/`not_in`, explicit `on_missing` | RDS-PUBLIC, EBS-ENCRYPT, CLOUDTRAIL |
| `network_exposure` | inline `aws_security_group` ingress: protocol, port overlap, CIDR prefix length 0 (IPv4/IPv6) | SG-SSH-OPEN (22), SG-RDP-OPEN (3389) |
| `iam_wildcard` | literal JSON / `jsonencode` policies: `Allow` + Action `*` + Resource `*` | IAM-WILDCARD |
| `secret_pattern` | file-scoped scan of the raw source with 3 named, linear-time pattern sets | GENERIC-SECRET |
| `related_resource` | an S3 anchor plus its inline or companion declarations (literal name, `.id` or `.bucket` reference) | S3-PUBLIC-BLOCK, S3-PUBLIC-ACL, S3-ENCRYPT-INTENT |

---

# Four outcomes

| Outcome | Meaning |
|---|---|
| **FAIL** | the declared configuration violates the control |
| **PASS** | the control was decided and satisfied |
| **INCONCLUSIVE** | the file does not let it be decided statically |
| **NOT_APPLICABLE** | no in-scope resource in the file |

Per control: any FAIL → FAIL; else any INCONCLUSIVE → INCONCLUSIVE; else all PASS → PASS; else NOT_APPLICABLE.

---

# Why INCONCLUSIVE matters

- A static tool that turns "I can't tell" into PASS hides risk.
- Within one resource: any FAIL → FAIL, else any unresolved → INCONCLUSIVE, else PASS (one open ingress beside a `var.cidr` ingress is **FAIL**).
- Standalone SG rule resources and `aws_iam_role` inline policies are observed but **not analysed**, so they are reported INCONCLUSIVE.
- Demo: `ambiguous.tf` has **0 failures but 8 of 10 controls INCONCLUSIVE**: labelled *"Incomplete assessment: this is not a clean result"*, coverage **2 of 10**.
- The product audit found the dashboard showing such a scan as clean; the first improvement commit (`3ea7ca6`) fixed it.

---

# Findings and evidence redaction

- **Exactly one finding per resource-level FAIL**, linked to its result. None for other outcomes; several failing resources are never collapsed into one.
- Enforced before commit in **both directions**: a FAIL without a finding, or a finding on a non-FAIL, rolls back the **whole** scan.
- Evidence is an **allow-listed typed dict** per evaluator and passes through a global redaction pass.
- Fixture secrets are AWS documentation examples and obviously fake strings only.

---

# Redacted evidence from the demo

Real evidence (`insecure.tf`, scan #4):

```text
insecure.tf:4   line 4, masked_value "AKIA****************", pattern_set aws_access_key
insecure.tf:37  line 37, masked_value "********", pattern_set generic_password_assignment
aws_security_group.ssh_open
                cidr 0.0.0.0/0, from_port 22, to_port 22, protocol tcp, ingress_index 0
```

- Leak check over every captured API response: the fixture's secret literals and secret-bearing source lines appear **0 times**.
- No `raw_block` or source field in any response.

---

# Weighted risk score

```text
risk = 100 × Σ weight_used (controls with aggregate FAIL)
           ÷ Σ weight_used (controls with aggregate PASS or FAIL)
```

- A **weighted failure ratio**: not a probability, and not a certification score.
- Each control counts **once**, however many resources fail; affected-resource counts are shown separately.
- `weight_used` is snapshotted at scan time (defaults: CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1).
- INCONCLUSIVE, NOT_APPLICABLE and skipped controls are excluded; a zero denominator gives **N/A, not 0**.

---

# Severity, coverage and snapshot integrity

- Shown beside the score: **conclusive coverage** ("x of y applicable controls conclusively assessed") and **highest failed severity**.
- Worked example from the requirements: under AWS-PRODUCTION (total weight 64), an open SSH port with everything else passing scores 100 × 10 ÷ 64 = **16**, a low number for a **CRITICAL** exposure, so the badge must be prominent.
- Demo: `TF-AWS-SG-SSH-OPEN` weight changed 10 → 20. Earlier scan #4 still read 64 ÷ 64 (snapshot weight 10); a new scan of the same file (#7) used 74 ÷ 74.
- The weight was then restored to 10; scan #4 was still unchanged.

---

<!-- _class: table-21 -->

# Demo results: real numbers

Run 2026-12-13 23:39 UTC against the live API (`make api`, `make dashboard`), all via `curl` → `docs/evidence/demo-run.md`

| File (AWS-PRODUCTION) | Scan | HTTP | Score | Highest failed | FAIL / INC / PASS / N/A | Coverage | Findings |
|---|---|---|---|---|---|---|---|
| `insecure.tf` | #4 | 201 | **100** | CRITICAL | 10 / 0 / 0 / 0 | 10 of 10 | 14 |
| `ambiguous.tf` | #5 | 201 | **0** | None | 0 / 8 / 2 / 0 | 2 of 10 | 0 |
| `secure.tf` | #6 | 201 | **0** | None | 0 / 0 / 10 / 0 | 10 of 10 | 0 |

Same scores, different meaning: `ambiguous.tf` and `secure.tf` both score 0, but coverage (2 vs 10 of 10) and the verdict tell them apart.

---

<!-- _class: table-19 -->

# Testing approach

| Practice | Evidence |
|---|---|
| Appendix A decision table | 115 scenarios (network 22, IAM 15, secrets 10, attribute 14, S3 23, uploads 12, risk 6, lifecycle/API 13); generated `docs/APPENDIX_A_COVERAGE.md`, checked by a test: **115 of 115 covered, 0 uncovered** |
| Test-first evaluators | a `test(engine): … Appendix A rows …` commit **before** each `feat(engine): implement …` commit (5 pairs, e.g. `78b5c6a` → `facecc1`) |
| Golden files | `secure.tf`, `insecure.tf`, `ambiguous.tf` + hand-derived `expected_results.json`; 9 fixture × policy cases |
| Contract, leakage, atomicity | parser contract tests pin every spike observation; leakage tests cover DB, API, snapshots, logs; FAIL without finding → rollback |
| Mutation-style sensitivity checks | deliberately break the code, confirm a test fails, restore byte for byte |
| Test count | recorded evidence run (`make test` → `docs/evidence/test-run.txt`): **1097 passed**, 0 failed, exit 0; current suite (after the D120 display fix): **1109 passed**, 0 failed |
| CI | GitHub Actions `tests` workflow has run and **passed** on `main` and on the `v1.0.0` tag ([Actions page](https://github.com/shafitechx/enterprise_security_guardrail_auditor/actions)) |

---

<!-- _class: table-19 -->

# AI orchestration approach

| Practice | How |
|---|---|
| Spec first | `docs/REQUIREMENTS.md` v1.6.2 is the source of truth, never edited by the agent; `CLAUDE.md` holds standing rules (audit log, timer, git, security invariants) |
| Approval gates | architecture and plan approved before code; each phase: full green suite, proposed message, explicit "yes" |
| Step-by-step commits | 33 commits before this deck; no amend, rebase or squash; nothing pushed until the final gate |
| Conservative defaults | anything unspecified → INCONCLUSIVE, a recorded decision (D1–D120) and a test |
| `prompts.md` (verbatim, chronological log): prompts and time | **32 prompts** from the session start at 2026-12-13T18:23:05Z to Prompt 32 at 2026-12-14T00:28:29Z: **6 h 05 m 24 s**; core MVP (spec → docs commit `3432948`) at **2 h 30 m 40 s**, inside the 4–6 h goal |
| `prompts.md`: bug fixes | **1 bug-fix prompt** (Prompt 28: coverage truncation, upload label). Prompt 29 (unchanged screens) was screenshots not yet retaken, not a code defect. The P0 "inconclusive shown as clean" defect came from the agent's own audit (Prompt 17), fixed after approval (Prompt 18) |

---

# Known limitations

- One-file static analysis: not a Terraform project or deployed-cloud assessment.
- Variables, modules, dynamic expressions, `for_each` and provider defaults may stay unresolved (INCONCLUSIVE).
- IAM: literal policy forms only (no trust/resource policies, role inline policies or managed-policy attachments).
- Network: inline `aws_security_group` ingress only; S3 results describe declared intent, not effective bucket state.
- Secret scanning can produce false positives and cannot guarantee detection.
- No authentication; ten controls are **not** comprehensive compliance coverage.

---

# Future roadmap

Requirements P1/P2, plus open items:

- **P1:** standalone SG rule resources, `aws_iam_policy_document`, trust/bucket policies, S3 versioning control, scan comparison, exceptions, ZIP/multi-file, CloudFormation, Checkov differential testing.
- **P2:** CLI gate, CI scanning of external repos, Docker, multi-user/RBAC, more providers and IaC formats.
- **Open:** show the sanitised failure reason for FAILED scans in History (an API change awaiting approval).

---

# AI transparency and cleanup

**AI transparency statement**
> Requirements and project scoping were drafted with AI assistance before implementation. Claude Code is the single tool for application implementation, debugging, tests and implementation documentation. Claude Code did not author the earlier scoping work.

- This deck was generated by Claude Code from repository facts only.
- The candidate did not edit code by hand. Every prompt is in `prompts.md`, and all test output and screenshots come from real runs.

**Cleanup statement**
> No cloud resources or accounts were created for this project.

---

# Tagle Tag

Tag: The Architect (with a Navigator edge · AI Ready)  
"You master what others skim -- depth is your edge"  
Current stage: AI Operator  
Dimensions: Growth Mindset 80 · Autonomy 86 · Competence 90 · Relatedness 79 · Innovation Readiness 85  
Assessment completed: December 12, 2026

---

<!-- _class: text-23 -->

# Tagle Tag: profile summary

Profile Summary:  
Shafi, you operate with a rare level of technical agency. You don't just 'use' AI; you architect it. Your transition from one-off prompting to building multi-layered, MCP-connected pipelines shows you understand that the value of AI lies in the system, not the chat window. You treat AI as a modular toolset, and your refusal to let it handle final sign-offs or sensitive data proves you prioritize system integrity over the convenience of automation.

Your biggest strength is your refusal to accept 'black box' behavior. When you hit a wall—like the unpredictability of AI-generated test cases—you don't just walk away; you define structural invariants and codify them into a resource for your team. You are a builder who treats feedback as a diagnostic tool, and you have successfully positioned yourself as a knowledge hub for your peers. You aren't just keeping up; you are actively shaping how your environment interacts with these tools.

Strengths:  
- Systems-thinking approach
- Empirical verification
- Collaborative knowledge sharing
