# GuardRail — Architecture, Implementation Plan, Risks and Traceability

**Status:** APPROVED (Prompt 4, 2026-12-13). **Implemented through Phase 8** (engine, API, persistence, scan pipeline, fixtures and golden tests, dashboard, security pass). **Product improvement phase in progress** (plan and records in §28, approved Prompt 18). Sections 1–11 are the approved design; where the implementation refined it, the decision log (§12, D1–D120) and the phase records (§16–§28) say how.
**Baseline:** `docs/REQUIREMENTS.md` v1.6.2, the source of truth. It is not edited; deviations and clarifications are recorded in §12 (Decision log).
**Phase 0 evidence:** `spikes/README.md` and `spikes/results/*.json` (commit `375cd4b`)

> Nothing in this document is a test result. Statements about python-hcl2 behaviour cite the recorded spike output. Everything else is design intent.

---

## 1. Component boundaries

```mermaid
flowchart LR
  subgraph Browser
    UI[Streamlit dashboard\ndashboard/app.py\n127.0.0.1:8501]
    SW[Swagger UI /docs]
  end
  subgraph API["FastAPI app (127.0.0.1:8000)"]
    MW[UploadLimitMiddleware\nbounded buffer + per-part size\nPOST /api/scans only]
    RT[Routes\nhealth · controls · policies · scans · settings]
    EH[Exception handlers\nsingle error shape]
    SV[Services\ncontrols · policies · settings · scans · risk · snapshot]
  end
  subgraph ENG["Engine (pure: no DB, no FastAPI, no logging of input)"]
    PA[parser.py\npython-hcl2 8.2.0 wrapper\nsanitised errors + line map]
    NO[normalizer.py\nResource · Unresolved · DynamicBlock]
    RG[registry.py\nexplicit dict]
    EV[evaluators/*\n5 evaluators]
    AG[aggregation.py]
    RS[risk.py]
    RD[redaction.py]
  end
  DB[(SQLite\nguardrail.db)]

  UI -- "HTTP JSON only (API_BASE_URL)" --> MW
  SW --> MW
  MW --> RT --> SV
  RT -.errors.-> EH
  SV --> PA --> NO --> EV
  RG --> EV
  EV --> RD
  SV --> AG --> RS
  SV <--> DB
```

| Component | Owns | Must not |
|---|---|---|
| `app/core/` | config (`pydantic-settings`), SQLAlchemy engine/session, error types and handlers, logging config, upload middleware | contain business rules |
| `app/api/routes/` | HTTP shapes, Pydantic request/response models, dependency injection | contain SQL or evaluation logic |
| `app/services/` | transactions, lifecycle rules, seeding, the scan pipeline, snapshot, persistence invariant | parse HCL itself |
| `app/engine/` | parse → normalise → evaluate → aggregate → score; redaction | import SQLAlchemy, FastAPI or `app.models`; log or raise with source text |
| `app/models/` | SQLAlchemy ORM tables | — |
| `app/schemas/` | API schemas and evaluator parameter schemas (shared by API and engine) | — |
| `app/seed/` | the 10 controls, 3 policies and settings defaults as Python data | — |
| `dashboard/` | Streamlit UI over HTTP | import `sqlalchemy`, `app.models`, `app.core.database` or any session module (architecture test L10) |

## 2. Data flow — `POST /api/scans`

```mermaid
sequenceDiagram
  participant C as Client
  participant M as UploadLimitMiddleware
  participant R as scans route
  participant S as ScanService
  participant E as Engine
  participant D as SQLite
  C->>M: multipart (file, policy_id)
  M->>M: buffer ≤ limit+16KiB, measure each part (python-multipart)
  alt any part > limit or body > limit+16KiB
    M-->>C: 422 FILE_TOO_LARGE (app never invoked)
  end
  M->>R: replay buffered body
  R->>S: validate(policy_id, filename, bytes)
  S->>D: load policy + controls
  Note over S: 404 NOT_FOUND → POLICY_NOT_ACTIVE → POLICY_NO_ACTIVE_CONTROLS → INVALID_EXTENSION → EMPTY_FILE → FILE_TOO_LARGE (re-check) → INVALID_ENCODING. No scan row is created.
  S->>E: parse(text)
  alt parse error
    S->>D: tx: Scan(status=FAILED, error_code=PARSE_ERROR, snapshot)
    S-->>C: 422 PARSE_ERROR {scan_id}
  end
  S->>E: normalise → evaluate ACTIVE controls → aggregate → risk
  S->>D: ONE tx: Scan(COMPLETED) + ControlResults + Findings → invariant check → commit (rollback on violation)
  S-->>C: 201 summary
```

The source text lives in one local variable of `ScanService.run()` and inside the engine call. It is passed by value, never assigned to an object attribute that outlives the request, and never put into an exception or log record.

## 3. Normalised model (engine boundary)

Built from the Phase 0 observations (spike items 1–10).

```python
# app/engine/normalizer.py
@dataclass(frozen=True)
class Unresolved:
    reason: str        # "reference" | "interpolation" | "expression" | "null" | "dynamic_block" | "unsupported"
    ref: tuple[str, str, str] | None = None   # only for an exact "${<type>.<name>.<attr>}" resource reference
    # The original expression text is deliberately NOT stored (it may contain secrets).

@dataclass(frozen=True)
class DynamicBlock:
    name: str          # e.g. "ingress"; content is never expanded

@dataclass
class Resource:
    type: str                     # quotes stripped: "aws_s3_bucket"
    name: str                     # "logs"
    address: str                  # "aws_s3_bucket.logs"
    attributes: dict[str, Any]    # normalised values (rules below); nested blocks → list[dict]
    raw_block: dict               # parser output, in memory only, excluded from repr/serialisation
    line: int | None              # from the parses_to_tree pass; None if not uniquely mapped
    existence: Literal["yes", "unknown"]
    existence_reason: str | None  # "count_non_literal" | "for_each" | "duplicate_address"
```

`raw_block` is declared with `field(repr=False)`. `Resource` has no `to_dict`, and evidence builders never receive a `Resource`.

**Normalisation rules** (each covered by a parser contract test; the spike row is in brackets):

| Parser value | Normalised |
|---|---|
| `bool`, `int`, `float` | unchanged [12] |
| `None` (`null`) | `Unresolved("null")` [12] (D13) |
| unquoted string beginning `${` and ending `}` | `Unresolved("reference", ref=(t,n,a))` if it matches `^\$\{([a-z0-9_]+)\.([A-Za-z0-9_-]+)\.([a-z_]+)\}$` and the type is not `var`, `local`, `data` or `module`; otherwise `Unresolved("reference"|"expression")` [3, 4] |
| `${jsonencode(<inner>)}` | re-parse `tmp = <inner>` (sanitised `parse_value_expression`); an object → `JsonEncoded(document)` normalised recursively; anything else → `Unresolved("expression")` [5] (D35) |
| quoted string `"..."` | strip the outer quotes → `process_escape_sequences` → if the content contains `${` or `%{` → `Unresolved("interpolation")`, else `str` [3b, 6, 12] |
| list | element-wise [2] |
| dict with `__is_block__` | block: drop `__is_block__` and `__comments__`, recurse [1] |
| dict without `__is_block__` | object: quoted keys stripped, recurse [12] |
| key `dynamic` | each entry → `DynamicBlock(name)` stored under `attributes["__dynamic__"]` [7] |
| `count` | int `0` → resource dropped; int ≥ 1 → `existence="yes"`; anything else (including the quoted `"1"`) → `existence="unknown"` [8] (D12) |
| `for_each` present (any value) | `existence="unknown"` [9] |
| duplicate address in a file | every copy gets `existence="unknown"`, reason `duplicate_address` (D15) |

Parser call: `hcl2.loads(text, serialization_options=SerializationOptions(with_comments=False, preserve_heredocs=False))`, plus `hcl2.parses_to_tree(text)` for line numbers (spike item 10: `with_meta` is a no-op in 8.2.0).

**Existence handling** is done once, in `evaluators/base.py`. Before calling an evaluator, every in-scope resource with `existence="unknown"` produces INCONCLUSIVE with the reason as its message, and it is not passed on to the evaluator. For `related_resource`, unknown-existence **companions** follow §8.5 instead (§4.5 below).

## 4. Evaluator registry and parameter schemas

```python
# app/engine/registry.py
REGISTRY: Final[Mapping[str, EvaluatorSpec]] = MappingProxyType({
    "attribute_match":  EvaluatorSpec(AttributeMatchParams,  attribute_match.evaluate),
    "network_exposure": EvaluatorSpec(NetworkExposureParams, network_exposure.evaluate),
    "iam_wildcard":     EvaluatorSpec(IamWildcardParams,     iam_wildcard.evaluate),
    "secret_pattern":   EvaluatorSpec(SecretPatternParams,   secret_pattern.evaluate),
    "related_resource": EvaluatorSpec(RelatedResourceParams, related_resource.evaluate),
})
def evaluate(params: BaseModel, resources: list[Resource], ctx: ScanContext) -> list[ResultRecord]
```

- `ScanContext` holds the sanitised filename and, for `secret_pattern` only, the in-memory source text.
- `ResultRecord(resource_address, outcome, evidence: dict, explanation: str, source_location: str | None)`.
- **Validation is shared:** the API (`POST`/`PUT /api/controls`) and the engine loader both call `REGISTRY[evaluator_type].params.model_validate(parameters_json)`. An unknown name gives `UNKNOWN_EVALUATOR`; a `ValidationError` gives `INVALID_PARAMETERS`. All parameter models use `ConfigDict(extra="forbid", strict=True)`.

### 4.1 Parameter schemas (Pydantic v2; §11.2 field names kept verbatim, D9)

```python
OnMissing = Literal["PASS", "FAIL"]

class FailWhen(BaseModel):
    operator: Literal["equals", "not_equals", "in", "not_in"]
    value: bool | int | float | str | list[bool | int | float | str]   # list required for in/not_in
class AttributeMatchParams(BaseModel):
    attribute: constr(pattern=r"^[a-z0-9_]{1,64}$")
    fail_when: FailWhen
    on_missing: OnMissing
    quantifier: Literal["any", "all"] = "any"

class NetworkExposureParams(BaseModel):
    port: conint(ge=0, le=65535)
    protocols: conlist(constr(pattern=r"^(-1|[a-z0-9]{1,16})$"), min_length=1)   # lower-cased on validation

class IamWildcardParams(BaseModel):
    policy_attributes: dict[constr(pattern=r"^aws_iam_[a-z_]+$"), constr(pattern=r"^[a-z_]+$")]

class SecretPatternParams(BaseModel):
    pattern_sets: conlist(Literal["aws_access_key", "generic_password_assignment", "private_key_block"], min_length=1)

class ValueInFails(BaseModel):  kind: Literal["value_in_fails"]; attribute: str; values: conlist(str, min_length=1)
class AllTrue(BaseModel):       kind: Literal["all_true"];       attributes: conlist(str, min_length=1)
class Present(BaseModel):       kind: Literal["present"];        block: str | None = None   # block required for inline
InlineCheck    = Annotated[ValueInFails | AllTrue | Present, Field(discriminator="kind")]
class CompanionCheck(...): type: constr(pattern=r"^aws_[a-z0-9_]+$") + the same discriminated kinds
class RelatedResourceParams(BaseModel):
    anchor_type: constr(pattern=r"^aws_[a-z0-9_]+$")
    inline: InlineCheck | None
    companions: list[CompanionCheck]
    on_missing: OnMissing
```

Cross-field validators: `in`/`not_in` require a list value; `present` inline requires `block`. The control's `resource_types` must contain `anchor_type` and every companion `type` (checked at control create).

### 4.2 Per-evaluator decision summary

| Evaluator | Decides | Evidence (allow-listed `TypedDict`) |
|---|---|---|
| `attribute_match` | literal compare (no type coercion, D14); `Unresolved` → INCONCLUSIVE; absent → `on_missing`; lists use `quantifier` | `{attribute, observed_value}`; the value is masked if the attribute name matches the secret-name list (D20) or the value is not a scalar/list of scalars |
| `network_exposure` | per ingress entry: protocol (case-insensitive string compare; `6` → `"6"`), port overlap (skipped for `-1`), CIDR via `ipaddress.ip_network(strict=False).prefixlen == 0`; missing or unresolved protocol, port or CIDR → entry INCONCLUSIVE (D22); invalid CIDR → entry INCONCLUSIVE; `DynamicBlock("ingress")` → INCONCLUSIVE; attribute-form non-empty `ingress = [...]` → INCONCLUSIVE (D16); `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule` → INCONCLUSIVE "unsupported rule resource; not analysed"; within-resource precedence §7.5 | `{ingress_index, from_port, to_port, protocol, cidr}` (the offending CIDR only) |
| `iam_wildcard` | §4.3 | `{statement_index, effect, action, resource}`, where action and resource contain only `"*"` |
| `secret_pattern` | §4.4 | `{pattern_set, line, masked_value}` |
| `related_resource` | §4.5 | `{anchor, declarations: [{source: "inline"\|companion address, kind, attribute, outcome, observed_value?}]}`; observed values only from the configured `values` list or a bool |

### 4.3 `iam_wildcard` document extraction

1. **Resource type:** `aws_iam_role` with an `inline_policy` block → INCONCLUSIVE "inline role policy not analysed". Without one, no result. Other types use `policy_attributes[type]`.
2. **Attribute absent** → INCONCLUSIVE (§8.3).
3. **Attribute value:**
   - `str`: `json.loads`; on failure → INCONCLUSIVE (I11). Heredocs arrive here as plain strings (D10).
   - `Unresolved("interpolation")` → INCONCLUSIVE (I10).
   - `JsonEncoded(document)` (produced by the **normaliser**, D35) → document; `Unresolved("expression")` from a jsonencode that did not re-parse to an object → INCONCLUSIVE (I13 uses the proven object form).
   - Anything else (`data.*.json`, `file()`, `templatefile()`) → INCONCLUSIVE (I9).
4. **Document:** `Statement` as an object or a list.
   - For each statement: `Effect` missing → INCONCLUSIVE (I12); `Effect` `Unresolved` → INCONCLUSIVE.
   - `Deny` → PASS for that statement.
   - `Allow` with `NotAction`/`NotResource` → INCONCLUSIVE (I8).
   - `Allow` without `Action` or `Resource` → INCONCLUSIVE.
   - `Allow`: FAIL if `"*"` is in the Action values **and** `"*"` is in the Resource values (exact equality, string or list). Else, if any Action or Resource element is `Unresolved`, INCONCLUSIVE. Else PASS.
5. **Combine statements** with §7.5 precedence.

### 4.4 `secret_pattern`

Named, fixed, linear-time regexes compiled at import (no nested quantifiers). The source is scanned line by line, including comment lines.

| Set | Pattern | Masking |
|---|---|---|
| `aws_access_key` | `\b(AKIA\|ASIA)[A-Z0-9]{16}\b` | first 4 characters kept, the rest `*` → `AKIA****************` |
| `generic_password_assignment` | `(?<![A-Za-z0-9_])"?(?:[A-Za-z0-9_]*_)?(password\|passwd\|secret\|token\|api_key\|apikey)"?\s*[=:]\s*"((?:[^"\\]\|\\.)*)"` (case-insensitive), then the captured value must be non-empty and must not contain `${` (implemented form, D71–D73; the earlier draft excluded every `$`) | `********` |
| `private_key_block` | `-----BEGIN (?:RSA \|EC \|DSA \|OPENSSH \|ENCRYPTED )?PRIVATE KEY-----` | `********` |

- Unquoted references (`var.x`, `random_password.x.result`) never match, because the pattern requires a quoted literal.
- Each match gives FAIL at `resource_address = "<sanitised-filename>:<line>"` and `source_location = "<line>"`. Several matches on one line give separate results (S8).
- No match gives one PASS at `"<filename>"` with the §8.4 caveat.
- These patterns are design intent. Their exact behaviour against S1–S10 is pinned by tests, not assumed.

### 4.5 `related_resource` anchor/companion algorithm

```text
anchors    = [r for r in resources if r.type == anchor_type]            # existence handled by base (§3)
if no anchors in file (incl. unknown-existence anchors): → [] → aggregate NOT_APPLICABLE   (B14)

for each companion spec C (type T):
  for each resource c of type T (present in file, existence yes or unknown):
     b = c.attributes.get("bucket")
     if b is Unresolved with ref (aws_s3_bucket, name, id|bucket) and an anchor with that name exists:
          match c → that anchor                                         (B2, B3)
     elif b is Unresolved with ref to aws_s3_bucket.<name> not in file:
          ignore c                                                       (B12)
     elif b is str (literal):
          anchors with literal bucket == b → match c → that anchor       (B6)
          none → "orphan literal companion" of type T
     else (Unresolved without a usable ref, e.g. var.name / interpolation):
          "unresolved companion" of type T                               (B8)
     if c.existence == unknown:
          if matched → anchor gets flag UNKNOWN_COMPANION                (B13)
          else       → treated as "unresolved companion" of type T

for each anchor A:
  decls = []
  if inline configured and declared on A (attribute present / block present):
       decls.append(check(inline, A.attributes))                         (B15, B19, B20)
  for each companion spec C:
       m = matched companions of type C.type for A (existence yes)
       if len(m) > 1 → decls.append(INCONCLUSIVE "conflicting configuration")   (B7)
       elif len(m) == 1 → decls.append(check(C, m[0].attributes))
  if decls == [] and no UNKNOWN_COMPANION:
       r = on_missing                                                    (B1, B16, B22, B10)
  else:
       r = precedence(decls ∪ {INCONCLUSIVE if UNKNOWN_COMPANION})        (§7.5)
  # file-wide uncertainty
  if r != FAIL:
       if any "unresolved companion" of any configured companion type → INCONCLUSIVE
              "unresolved companion of type <T> may apply"               (B8; B9 keeps FAIL)
       elif A has no literal bucket name and an "orphan literal companion" of a configured type exists
              → INCONCLUSIVE "companion with literal name may belong to this bucket"   (B11)
  emit r for A
```

**Check kinds** (§8.5):
- `value_in_fails`: attribute missing inside an existing companion → INCONCLUSIVE (B18). Literal in values → FAIL. Other literal → PASS. Unresolved → INCONCLUSIVE.
- `all_true`: any flag `False` or missing → FAIL (B3, B4). Else any `Unresolved` → INCONCLUSIVE (B5). Else PASS. FAIL dominates within the companion per §7.5.
- `present`: a declaration exists → PASS.

Companions never produce results of their own. "Missing companion" (`decls` has no companion entry) and "missing attribute inside a companion" (a companion entry exists and is evaluated by its kind) are separate code paths with separate tests.

## 5. API contracts and error handling

Base path `/api`, JSON. Pydantic v2 models for every request and response. `/docs` (Swagger) is enabled. Bound to `127.0.0.1`.

| Method / path | Request | Success | Errors |
|---|---|---|---|
| `GET /health` | — | 200 `{status:"ok", version, hcl2_version}` | — |
| `GET /api/controls` | query `name` (case-insensitive substring), `evaluator_type`, `severity`, `status` | 200 `[ControlOut]` | VALIDATION_ERROR |
| `POST /api/controls` | `ControlCreate` (`risk_weight` optional → the severity default from settings) | 201 `ControlOut` | VALIDATION_ERROR, UNKNOWN_EVALUATOR, INVALID_PARAMETERS |
| `GET /api/controls/{id}` | — | 200 `ControlOut` | NOT_FOUND |
| `PUT /api/controls/{id}` | `ControlUpdate` (all fields optional; immutable fields accepted only if unchanged) | 200 | NOT_FOUND, IMMUTABLE_FIELD, UNKNOWN_EVALUATOR, INVALID_PARAMETERS, INVALID_STATUS_TRANSITION |
| `POST /api/controls/{id}/archive` | — | 200 (idempotent on an already-archived control) | NOT_FOUND |
| `GET /api/policies` | — | 200 `[PolicyOut]` (with control keys) | — |
| `POST /api/policies` | `PolicyCreate {policy_key, name, description, status, control_ids[]}` | 201 | VALIDATION_ERROR, POLICY_EMPTY, CONTROL_ARCHIVED, NOT_FOUND (unknown control id) |
| `GET /api/policies/{id}` | — | 200 `PolicyOut` with full control objects | NOT_FOUND |
| `PUT /api/policies/{id}` | `PolicyUpdate` (`control_ids` is a full replacement, D21) | 200 | NOT_FOUND, IMMUTABLE_FIELD, POLICY_EMPTY, CONTROL_ARCHIVED, INVALID_STATUS_TRANSITION |
| `POST /api/scans` | multipart `file`, `policy_id` | 201 `ScanSummary` | see §2 order; PARSE_ERROR adds `scan_id` |
| `GET /api/scans` | — | 200 `[ScanListItem]`, newest first | — |
| `GET /api/scans/{id}` | — | 200 `ScanDetail {summary, aggregates[], results[], skipped[], snapshot}` | NOT_FOUND |
| `GET /api/scans/{id}/findings` | — | 200 `[FindingOut]` | NOT_FOUND |
| `GET /api/settings` | — | 200 `{severity_weights, max_upload_bytes, effective_max_upload_bytes, max_upload_bytes_source}` | — |
| `PUT /api/settings` | partial `{severity_weights?, max_upload_bytes?}` | 200 | VALIDATION_ERROR |

`ScanSummary`: `{scan_id, status, policy_key, filename, sha256, byte_size, risk_score (float|null), risk_score_display (int|"N/A"), numerator, denominator, highest_failed_severity ("CRITICAL"…|"None"), outcome_counts {PASS,FAIL,INCONCLUSIVE,NOT_APPLICABLE}, skipped_count, coverage {conclusive, applicable, display}, affected_resources_by_control, created_at, completed_at}`.

**Error handlers** (`app/core/errors.py`):
- `AppError(code, http_status, message, extra)` → `{"error": {"code", "message", **extra}}`.
- `RequestValidationError` → 422 `VALIDATION_ERROR`, with the message built from field locations only (no input values echoed).
- Starlette `HTTPException` (404 routes, 405) → `NOT_FOUND` or `VALIDATION_ERROR` shape.
- `Exception` → 500 `INTERNAL_ERROR` `"An unexpected error occurred."`; it is logged with the exception type only. No `exc_info` is logged for engine paths.
- A test asserts that no response body anywhere contains the key `"detail"` or `"Traceback"`.

## 6. Persistence model

SQLAlchemy 2.0 declarative. `PRAGMA foreign_keys=ON` is set on every connection through an event listener. `check_same_thread=False`. `create_all` at startup.

| Table | Columns (key constraints) |
|---|---|
| `security_controls` | id PK, control_key UNIQUE NOT NULL, name, description, resource_types JSON, evaluator_type, parameters_json JSON, severity, risk_weight FLOAT CHECK > 0, remediation, status, created_at, updated_at |
| `policies` | id PK, policy_key UNIQUE, name, description, status, created_at, updated_at |
| `policy_controls` | policy_id FK, control_id FK, PK(policy_id, control_id) |
| `scans` | id PK, policy_id FK, filename, sha256, byte_size, status (COMPLETED/FAILED), error_code NULL, created_at, completed_at, risk_score FLOAT NULL, summary_json JSON, snapshot_json JSON |
| `control_results` | id PK, scan_id FK NOT NULL (index), control_key, resource_address, outcome CHECK IN (PASS, FAIL, INCONCLUSIVE, NOT_APPLICABLE), severity, weight_used, evidence_json, explanation, source_location NULL, evaluated_at |
| `findings` | id PK, **control_result_id FK NOT NULL UNIQUE**, title, description, severity, weight_used, remediation, status DEFAULT 'OPEN' |
| `system_settings` | key PK, value JSON |

- **Resource-level rows:** PASS/FAIL/INCONCLUSIVE results are `control_results` rows. Aggregates, NOT_APPLICABLE controls and skipped controls live in `summary_json.aggregates[]` and `summary_json.skipped[]` (D3). They are derived by `aggregation.aggregate(results, evaluated_control_keys)`, a pure function. `GET /api/scans/{id}` recomputes aggregates from the rows and returns the stored summary, and a test asserts the two agree.
- **Atomic write and invariant** (`services/scans.py`):

```python
def persist_completed_scan(session, scan: Scan, results: list[ControlResult], findings_by_result: dict) -> None:
    with session.begin():                          # one transaction
        session.add(scan); session.flush()
        for r in results: r.scan_id = scan.id; session.add(r)
        session.flush()
        for r in results:
            if r.outcome == "FAIL": session.add(build_finding(r))   # same tx
        session.flush()                            # UNIQUE(control_result_id) enforces ≤ 1
        assert_finding_invariant(session, scan.id) # enforces = 1 for FAIL, 0 for non-FAIL
    # leaving the block commits; any exception rolls back everything (scan row included)

def assert_finding_invariant(session, scan_id):
    fail_ids     = {ids of control_results where scan_id and outcome == FAIL}
    non_fail_ids = {ids of control_results where scan_id and outcome != FAIL}
    finding_ids  = Counter(control_result_id of findings joined to this scan)
    if set(finding_ids) != fail_ids or any(v != 1 for v in finding_ids.values()) or (set(finding_ids) & non_fail_ids):
        raise ScanIntegrityError()                 # → rollback → 500 INTERNAL_ERROR
```

Mandatory tests call `persist_completed_scan` directly with three forged inputs: a FAIL result with no finding, a finding on a PASS result, and a duplicate finding. Each must leave **zero** rows in `scans`, `control_results` and `findings`.

## 7. Snapshot structure (`scans.snapshot_json`, immutable)

```json
{
  "schema_version": "1",
  "app": {"version": "1.0.0", "git_commit": "<short sha or null>", "python_hcl2": "8.2.0", "normalizer_schema": "1", "evaluator_schema": "1"},
  "source": {"filename": "main.tf", "sha256": "…", "byte_size": 1234},
  "policy": {"id": 1, "policy_key": "AWS-PRODUCTION", "name": "…", "description": "…", "status": "ACTIVE", "control_keys": ["…"]},
  "controls": [
    {"control_key": "TF-AWS-SG-SSH-OPEN", "name": "…", "description": "…", "resource_types": ["…"],
     "evaluator_type": "network_exposure", "parameters_json": {…}, "severity": "CRITICAL",
     "risk_weight": 10, "weight_used": 10, "remediation": "…", "status_at_scan": "ACTIVE"}
  ],
  "skipped": [{"control_key": "…", "reason": "skipped (inactive)"}],
  "settings": {"severity_weights": {…}, "max_upload_bytes": 1048576},
  "scan": {"status": "COMPLETED", "error_code": null, "created_at": "…", "completed_at": "…"}
}
```

The snapshot never contains source text, `raw_block` or parser output. History and detail views read **only** the snapshot and stored results, never live control rows (R5).

## 8. Threat boundaries

```mermaid
flowchart TB
  subgraph Untrusted
    F[Uploaded .tf bytes]
    J[Control/policy/settings JSON]
  end
  subgraph TB1["Boundary 1: transport"]
    MW[Upload limit middleware]
    PV[Pydantic strict schemas + registry]
  end
  subgraph TB2["Boundary 2: in-memory engine"]
    P[parser: no execution, sanitised errors]
    E[evaluators: allow-listed evidence]
  end
  subgraph TB3["Boundary 3: output / persistence"]
    RD[redaction.scrub at serialisation]
    DB[(SQLite: metadata + redacted results)]
    LG[logs: no source, no values]
  end
  F --> MW --> P --> E --> RD --> DB
  J --> PV --> DB
  E --> LG
```

| Threat (§15) | Control as implemented | Verifying tests (the full map is in §27) |
|---|---|---|
| Untrusted Terraform | Parsed only (lark grammar); no `terraform`, subprocess or `eval`; sanitised `ParseFailure` without a chained cause | `test_app_code_never_executes_code_or_spawns_processes`, `test_parse_error_is_sanitised_with_position_only`, `test_U9_parse_error_creates_failed_scan_with_sanitised_message` |
| Secrets in source | Allow-listed evidence per evaluator, plus the global scrub in the runner (D111), log filter, dashboard allow-list (D106) | `test_S10_end_to_end_upload_leaks_nothing_anywhere`, `test_runner_redacts_output_of_any_evaluator`, `test_results_show_findings_with_remediation_and_only_redacted_evidence` |
| `raw_block`/source leakage | `repr=False`, memory only, never serialised or snapshotted | `test_raw_block_is_available_in_memory_but_not_a_dataclass_field`, `test_snapshot_never_contains_source_or_raw_block`, `test_S10_log_records_do_not_contain_source_or_secrets` |
| ReDoS | Named pattern sets only (`Literal` enum) | `test_evaluator_params.py` (pattern-set validation), `test_strict_mode_does_not_coerce_string_booleans` |
| Oversized upload | Buffered middleware v2 enforces the limit before multipart parsing, plus a handler re-check | `test_U8_one_mib_plus_one_byte_is_rejected_before_multipart_parsing`, `test_oversized_chunked_upload_without_content_length_is_rejected`, `test_lying_small_content_length_does_not_bypass_the_limit` |
| Path traversal | Display-only sanitised filename (D7); no app temp files; uploads closed in `finally` (D110) | `test_filename_is_sanitised_for_display`, `test_upload_filename_never_reaches_the_filesystem`, `test_handler_closes_every_upload_part_in_finally` |
| Unauthenticated | Bound to 127.0.0.1 (Makefile, Settings, `.streamlit/config.toml`); README warning | `test_makefile_targets_bind_localhost`, `test_defaults_bind_localhost_and_use_sqlite`, `test_no_run_configuration_binds_beyond_loopback` |
| Malformed params | Registry plus strict, closed Pydantic schemas | `test_every_request_schema_forbids_unknown_fields`, `test_every_evaluator_parameter_schema_is_strict_and_closed`, `test_every_write_endpoint_rejects_unknown_fields`, L2/L3 |

## 9. Dashboard/API boundary

- **Channel:** `dashboard/api_client.py` is the dashboard's only channel. It uses `httpx` against `API_BASE_URL` (default `http://127.0.0.1:8000`).
- **Screens:** `dashboard/app.py` renders the six screens of §14.2.
- **No local computation:** `dashboard/views.py` turns API responses into the gauge, chart and tables. Every number shown (score, coverage, counts) comes from the API; the dashboard does no scoring.
- **Architecture tests (L10, D105):** `ast` walks `dashboard/**/*.py`. A test fails on any import of:
  - `sqlalchemy` or `sqlite3`;
  - `app.models`, `app.core.database`, `app.services`;
  - any module whose path names a session;
  - anything from the backend package `app`.

  Only `api_client.py` may import an HTTP library. Companion tests prove the checker fires on violations and allows the client's legitimate imports.

## 10. Dependency-ordered implementation plan (REQUIREMENTS §17)

Estimates are planning figures. Every phase ends with the full suite run and its output shown, then a commit, as you instruct.

| Phase | Tasks | Outputs | Tests added | Est. |
|---|---|---|---|---|
| 0 ✅ | Parser spike | `spikes/` | — (evidence only) | done (≈4 min of measured work + write-up) |
| 1 Skeleton | venv, pinned `requirements.txt` (versions above + sqlalchemy, pydantic-settings, streamlit, pytest), `app/core` (config, database, errors, logging), `app/main.py` with `/health`, `Makefile`, `.env.example`, `.gitignore` (adds `.venv/`, `.session_start`), GitHub Actions workflow (3.12), pytest fixtures (temp DB, dependency override) | runnable API | test_health, L9 (error shape, no `detail`), L13 (app DB untouched), INTERNAL_ERROR handler | 0:30 |
| 2 Parser/normaliser | `engine/parser.py` (sanitised `ParseFailure`), `engine/normalizer.py`, line map, existence rules | engine boundary | `tests/unit/test_parser_contract.py` (every spike row), `test_normalizer.py` (count/for_each/dynamic/null/duplicate) | 0:35 |
| 3 Models, seed, CRUD | models, `seed/` (10 controls, 3 policies, settings; idempotent; associations only on first insert), services and routes for controls/policies/settings, lifecycle and status transitions | CRUD API + `/docs` | L1–L9, L11, L12, seed idempotency, filters | 1:00 |
| 4 Evaluators | base (existence), attribute_match → network_exposure → iam_wildcard → secret_pattern → related_resource; `redaction.py` | registry complete | A1–A14, N1–N22, I1–I15, S1–S9, B1–B23 unit tests | 1:45 |
| 5 Scan pipeline | upload middleware v2, validation order, aggregation, risk, snapshot, persistence + invariant, history and findings routes | end-to-end API (**MVP checkpoint ≈ 4h45m of work**) | U1–U12, R1–R6, invariant/rollback, duplicate finding, S10 leak tests | 0:50 |
| 6 Fixtures/golden | `secure.tf`, `insecure.tf`, `ambiguous.tf`, `expected_results.json` | golden contract | `tests/integration/test_golden.py`, Appendix-A coverage meta-test (every ID appears in some test name or docstring) | 0:35 |
| 7 Dashboard | 6 pages over HTTP | UI | L10 architecture test | 0:50 |
| 8 Hardening/docs | README (Mermaid, setup, supported/unsupported forms, limitations, no-auth warning, fake-secret note), finalise this doc | docs | no-subprocess architecture test, error-code catalogue coverage test | 0:40 |
| 9 Submission | deck, cleanup statement, tag `v1.0.0`, push only at your explicit gate | release | full suite fresh run | 0:30 |

**Total remaining estimate: about 7h35m.** The 4–6 hour goal is at risk; the MVP checkpoint (API end to end) lands around 4h45m–5h. If time runs short, cut in §17 order: the create-control UI (the API stays, C1) → history simplified to list/detail → dashboard polish. Never cut: four outcomes, parser safety, redaction, risk correctness, golden tests, the API boundary.

## 11. Risk register

| ID | Risk | L / I | Mitigation | Evidence or trigger |
|---|---|---|---|---|
| R-P1 | **Parser uncertainty:** python-hcl2 8.2.0 output differs for constructs not in the spike | M / H | Contract tests pin the observed shapes; unknown shapes → `Unresolved("unsupported")` → INCONCLUSIVE; the exact version is pinned | a contract test fails on upgrade |
| R-P2 | `with_meta` is a no-op; line numbers need a second `parses_to_tree` pass | H (observed) / L | Second pass; on mismatch or duplicates → `line=None` (allowed by §7.2) | spike item 10 |
| R-P3 | Parser exception text contains source | H (observed) / H | Fixed message with line/column only; `raise … from None`; leak test with a secret near the syntax error | spike `13_syntax_error` |
| R-N1 | **HCL normalisation:** literal vs expression confusion | M / H | Quote-preserving default (`strip_string_quotes=False`); an unquoted `${…}` string is always `Unresolved`; quoted + `${` → `Unresolved`; no type coercion (D14) | spike rows 3, 3b, 12 |
| R-N2 | `$${` escapes are not unescaped, so a literal containing `$${` is treated as unresolved | L / L | Errs conservative (INCONCLUSIVE); documented | spike D_escape_examples |
| R-J1 | **jsonencode support:** text surgery on `${jsonencode(…)}` misreads composite expressions | M / M | Exact prefix/suffix match + re-parse must give a dict; any error → INCONCLUSIVE; contract tests for each supported form plus negative forms (`merge(jsonencode…)`, `for` expressions) | spike `05_*` |
| R-S1 | **S3 anchor/companion matching:** wrong association gives false PASS/FAIL | M / H | Matching only by exact ref regex or literal equality; unresolved and orphan rules from §8.5 implemented literally; 23 B-row tests + golden | B1–B23 |
| R-S2 | Combinatorial edge cases (unknown-existence companion + orphan literal + interpolated anchor) | M / M | Precedence written as one pure function; property-style table test over combinations | — |
| R-L1 | **Evidence/secret leakage** via evidence, explanation, logs, exceptions, DB or API | M / H | Typed evidence builders; explanations from fixed templates (no observed strings except allow-listed values); global scrub; log filter; leak tests scan caplog, every API JSON body and `SELECT *` of every table for the fixture secrets | S10, A14 |
| R-U1 | **Upload size enforcement:** pass-through counting can't meet U8 | H (observed) / H | Buffered per-part middleware v2 (proven); handler re-check; bounded memory ≈ limit + 16 KiB | spike item 11 |
| R-U2 | Middleware buffering affects other routes | L / M | Applied to `POST /api/scans` only | route-scoped test |
| R-D1 | Python 3.14 system default vs 3.12 target | L / M | `.venv` on 3.12.16; CI pinned to 3.12 | — |
| R-T1 | **Schedule:** ≈ 115 Appendix-A rows + golden + leak tests exceed 4–6h | H / M | MVP checkpoint at Phase 5; §17 cut order; table-driven parametrised tests (one test function covers many row IDs, each ID in a `pytest.param(id="N12")`) | elapsed time reported every turn |
| R-T2 | Rework if an assumption in §13 is rejected | M / M | Approval gate now; the assumptions are listed explicitly | your review |
| R-G1 | Fixture secrets trip GitHub push protection | L / M | AWS documented example key `AKIAIOSFODNN7EXAMPLE`, `hunter2-fake`, a truncated fake PEM header | push at Step 15 |

## 12. Decision log

| ID | Decision | Rationale / source |
|---|---|---|
| D1 | The repository root is this folder; no nested `guardrail/` | Matches the GitHub repo; §18 allows adjustment |
| D2 | Python 3.12.16 venv; CI 3.12 | spec stack |
| D3 | NOT_APPLICABLE and skipped controls are stored per control in `summary_json`/snapshot, not as `control_results` rows | §9: a resource-level result needs a resource; prior M3 |
| D4 | Upload limit = buffered per-part middleware v2 + body cap `limit + 16 KiB` + handler re-check | spike item 11 |
| D5 | A failed parse persists a FAILED scan with its snapshot, no results | §12 |
| D6 | Invariant violation → full rollback → 500 `INTERNAL_ERROR` | server fault, not client |
| D7 | Display filename: basename, `[A-Za-z0-9._-]`, max 128 chars, else `upload.tf` | path-traversal safety |
| D8 | Score stored exactly; API also returns the rounded `risk_score_display` | §10 |
| D9 | §11.2 parameter field names are used verbatim | no rename needed |
| D10 | Parse with `with_comments=False, preserve_heredocs=False` | spike items 6, 10 |
| D11 | Line numbers from `parses_to_tree` block `meta.line` | spike item 10 |
| D12 | Only native int `count` is literal; quoted `"1"` → existence unknown → INCONCLUSIVE | spike item 8; conservative |
| D13 | `null` attribute value → `Unresolved("null")` → INCONCLUSIVE, not "missing" | conservative; Terraform treats `null` as unset, but we don't simulate |
| D14 | No type coercion: `"true"` ≠ `true`, `"22"` ≠ `22`. A type mismatch between a literal and the expected bool/number → INCONCLUSIVE ("type coercion not simulated"). Exception: protocol is compared as a case-insensitive string per §8.2 | spike row 12; conservative |
| D15 | Duplicate resource address → every copy existence unknown → INCONCLUSIVE | spike: parser accepts duplicates |
| D16 | Attribute-form `ingress = [ {...} ]` (non-empty) → INCONCLUSIVE; `ingress = []` → no ingress | not in P0 forms; conservative |
| D17 | `1 MB` = 1,048,576 bytes | prior M1 |
| D18 | Validation order: middleware size → policy 404 → POLICY_NOT_ACTIVE → POLICY_NO_ACTIVE_CONTROLS → INVALID_EXTENSION → EMPTY_FILE → FILE_TOO_LARGE (re-check) → INVALID_ENCODING | prior M2 |
| D19 | A secret inside a `count = 0` resource is still FAIL (raw-source scan) | prior M4 |
| D20 | `attribute_match` evidence masks `observed_value` when the attribute name matches `(?i)(password\|secret\|token\|key\|credential)` | prior M5 |
| D21 | Policy `PUT control_ids` is a full replacement; L4/L5 are checked against existing associations | prior M12 |
| D22 | Ingress entry missing `protocol`, `from_port` or `to_port` (non `-1`) → entry INCONCLUSIVE | prior M6 |
| D23 | Duplicate `control_key`/`policy_key` on create → 422 `VALIDATION_ERROR` | prior M7 |
| D24 | Changing severity does not change `risk_weight`; the default applies only at create without `risk_weight` | prior M8 |
| D25 | Control `PUT status=ARCHIVED` → 422 `INVALID_STATUS_TRANSITION` | prior M9 |
| D26 | Settings: weights > 0; `max_upload_bytes` 1 … 10,485,760 | prior M10 (upper bound is my choice) |
| D27 | `GET /api/settings` returns the stored and effective upload limit plus its source (`env` or `db`) | prior M11 |
| D28 | `POST /api/controls` (API) is never cut; only the create-control UI may be cut | prior C1; needed by L12 |
| D29 | Starlette `HTTPException`: 404 → `NOT_FOUND`; ≥ 500 → `INTERNAL_ERROR`; other 4xx (e.g. 405) keep their HTTP status with code `VALIDATION_ERROR`. Validation messages list field locations and error types only, never submitted values | Phase 1; the catalogue has no 405 code; no new codes invented |
| D30 | The git commit for snapshots/health is read from `.git/HEAD`/refs files (or `APP_GIT_COMMIT`), not via `subprocess`. An architecture test forbids `subprocess`, `pickle`, `eval`, `exec`, `os.system` and `popen` anywhere in `app/` | Phase 1; enforces "never executed" structurally |
| D31 | Logging policy has two layers: (1) app code logs metadata only; the unhandled-exception handler logs the exception **type** only; (2) `SensitiveDataFilter` on root handlers suppresses any record (message, args, exception, traceback) containing a value registered with `sensitive_values(...)`. Multi-line values such as the full source are also matched line by line (lines ≥ 8 chars). Values < 4 chars are ignored | Phase 1; REQUIREMENTS §7.2, §15 |
| D32 | Each `create_app(settings)` instance owns its engine and session factory (`app.state`); `get_db` reads from `request.app.state`. Tests build apps with a `tmp_path` DB; `tests/conftest.py` sets `DATABASE_URL` to a temp dir before any app import; `pytest_sessionfinish` fails the run if `./guardrail.db` changed (L13) | Phase 1; REQUIREMENTS §16.2 isolation |
| D33 | `make dashboard` runs Streamlit with `--server.headless true` | Phase 1 smoke test: without it, Streamlit blocked on an interactive first-run e-mail prompt |
| D34 | §14 Q1–Q5: approval was given without answers, so the stated defaults apply. Q1 (Tagle Tag) stays open; Q3/Q4/Q5 accepted as written | Prompt 4 |
| D35 | `jsonencode({...})` is resolved in the **normaliser** into `JsonEncoded(document)`, not by `iam_wildcard` reading the raw parser string. Evaluators therefore never see raw python-hcl2 output (enforced by `test_evaluators_never_consume_raw_parser_output`: no `hcl2`/`lark`/`app.engine.parser` imports, no `raw_block`, no `__is_block__`) | Phase 2; Prompt 5 "evaluators must never consume raw output" |
| D36 | Nested blocks normalise to `Block` (a `dict` subclass); attribute-form objects stay plain `dict`. `dynamic "x"` → `attributes["__dynamic__"] = [DynamicBlock("x")]`, at resource level and inside blocks | Phase 2; D16 needs block vs attribute form; spike items 1, 7 |
| D37 | `count`/`for_each` are removed from `attributes` and represented only by `existence`. Precedence: duplicate address → `unknown` (even with `count = 0`) > `for_each` → `unknown` > `count`. Only a native int counts as literal: `0` excluded, `≥ 1` yes; negative, float, bool, null, quoted or expression → `unknown` | Phase 2; §7.3, D12, D15; conservative |
| D38 | `Resource.attributes` and `raw_block` are excluded from `repr`/`str`; `raw_block` is not a dataclass field (absent from `asdict`); `Resource` refuses `pickle` and `deepcopy`; `Unresolved` has only `reason` and `ref`; `JsonEncoded` hides its document from `repr`. `ParsedDocument`/`NormalizedDocument` hold no source text | Phase 2; found by a failing test: the first draft's `repr` exposed literal attribute values |
| D39 | Any string the parser returns that is neither quoted nor `${…}` → `Unresolved("unsupported")`. A quoted string containing `${` or `%{` before **or** after unescaping (`$${`, `\u0024{`) → `Unresolved("interpolation")` | Phase 2; conservative |
| D40 | `line` comes only from `ParsedDocument.resource_lines` (lark tree `meta.line`); a resource not in that map, or duplicated, has `line = None`. Nothing is inferred from text | Phase 2; Prompt 5 |
| D41 | ARCHIVED (controls and policies) is terminal for **status** only. Other editable fields (name, description, weight, remediation) remain editable because archived controls are never evaluated. Sending the unchanged status `ARCHIVED` is a no-op | Phase 3; §5 is silent on non-status edits |
| D42 | Control `PUT` check order: unregistered `evaluator_type` → `UNKNOWN_EVALUATOR` (L2) **before** the immutable-field check → `IMMUTABLE_FIELD` (L1). Immutable fields (`control_key`, `evaluator_type`, `resource_types`, `policy_key`) are accepted when sent unchanged | Phase 3; L1/L2 overlap |
| D43 | Create accepts status `ACTIVE`/`INACTIVE` only (anything else → `VALIDATION_ERROR`). `policy_key` uses the same pattern as `control_key` (`^[A-Z0-9-]{3,64}$`) | Phase 3; §5/§6 |
| D44 | `resource_types` rules: no duplicates; `secret_pattern` requires exactly `["*"]`; other evaluators may not use `"*"` (→ `VALIDATION_ERROR`). Types named in parameters (`anchor_type`, companion `type`, `policy_attributes` keys) must appear in `resource_types` (→ `INVALID_PARAMETERS`) | Phase 3; §5 |
| D45 | Parameter schemas are `strict` (no coercion: `"22"` is not a port, `"true"` stays a string) and `extra="forbid"`. Error messages list locations and error types only | Phase 3; §7.1, §15 |
| D46 | `persist_completed_scan(session, scan, results, findings)` takes `(ControlResult, Finding)` pairs and sets `control_result_id` explicitly, so a duplicate reaches the DB UNIQUE constraint instead of being silently detached by the ORM's one-to-one relationship. The invariant runs after the final flush and before commit; `ScanIntegrityError` → rollback → 500 `INTERNAL_ERROR` | Phase 3; §13.2 |
| D47 | Policy `control_ids`: de-duplicated, order kept; `null` or `[]` → `POLICY_EMPTY`; an unknown id → 404 `NOT_FOUND` | Phase 3; §6 |
| D48 | Scan **read** routes (`GET /api/scans`, `/{id}`, `/{id}/findings`) are implemented in Phase 3 over the persistence layer; `POST /api/scans` arrives with the pipeline in Phase 5. The 7 upload/scan error codes are triggered in Phase 5; `test_error_catalogue.py` pins that list | Phase 3 |
| D49 | `attribute_match`: a nested block, object or `jsonencode` value for the configured attribute → INCONCLUSIVE (unsupported shape). An absent attribute with a `dynamic` block of the same name → INCONCLUSIVE, not `on_missing` (the dynamic block may define it) | §8.1 silent; conservative |
| D50 | `attribute_match` list values: `any` (default) → FAIL if any literal element matches; otherwise INCONCLUSIVE if any element is unresolved or type-mismatched; otherwise PASS. An empty list is PASS. `all` → PASS if any literal element does not match; otherwise INCONCLUSIVE if any element is undecided; otherwise FAIL. An **empty list under `all` → INCONCLUSIVE** (no vacuous truth) | §8.1 defines the quantifier but not empty/undecided lists; §7.5 precedence; conservative |
| D51 | Type rule (extends D14): kinds are bool, number and string. **bool is never a number** (Python's `True == 1` is excluded). A literal whose kind is not among the configured value kinds → INCONCLUSIVE. For `in`/`not_in`, membership is tested only against configured values of the same kind | §8.1; conservative |
| D52 | Engine entry point `runner.run_control(spec, doc, ctx)`: validate params via the registry → existence guard (§7.3) on result-bearing types (default: all of the control's `resource_types`; an evaluator may narrow it with `result_types`, e.g. `related_resource` anchors in its phase) → evaluator → **global redaction pass** on every result → `ResultRecord`. Results are ordered by resource order in the file | Phase 4 |
| D53 | Global redaction (`app/engine/redaction.py`): keys matching `(?i)(password\|passwd\|secret\|token\|api_?key\|private_?key\|credential\|key)` are fully masked; AWS key IDs anywhere become `AKIA****************`; any string containing a private-key header → `********`; non-JSON values → `<non-literal>`; evidence strings are truncated at 128 chars, explanations at 600. Evaluator explanations never include observed values. The same name pattern drives `attribute_match` `observed_value` masking (D20, widened to `api_key`/`private_key`) | §8.4, §15 |
| D54 | A14 is split by component. The `attribute_match` part (RDS PASS, evidence only `publicly_accessible`, password absent from results) is tested in `test_attribute_match.py::test_A14_*`. The "separate secret FAIL" part is tested with `secret_pattern` (A14 is also traced to `test_leakage.py`) | Appendix A row spans two evaluators |
| D55 | `aggregation.aggregate_outcome` (§9) and `results.precedence` (§7.5) are implemented now as pure functions, because A10 needs NOT_APPLICABLE | Phase 4 |
| D56 | `network_exposure` analyses `aws_security_group` only. **Every other type** in the control's `resource_types` (seeded: `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`) gives one INCONCLUSIVE at its own address, "unsupported rule resource; not analysed". The runner's existence guard still applies first (`count = 0` → excluded; `for_each` → INCONCLUSIVE) | §8.2, N18, N19 |
| D57 | Per-entry logic is a three-valued AND of the §8.2 conditions (protocol, ports, unrestricted CIDR): all true → FAIL; **any definitely false → PASS**, even if another condition is unknown (e.g. `udp` + `var` CIDR, or an unresolved protocol + only `10.0.0.0/8`); otherwise INCONCLUSIVE. A definitely-false condition proves the entry cannot expose the port, so this is not a guess | §8.2 "exposes when all hold" |
| D58 | An invalid CIDR literal makes its entry INCONCLUSIVE **even when protocol or ports do not match** (literal reading of §8.2), unless the same entry FAILs through another, valid unrestricted CIDR (§7.5). The invalid literal is never echoed (evidence `cidr = null`) | §8.2, N16; conservative |
| D59 | Ports must be native integers. Missing, unresolved, quoted (`"22"`, D14), non-integer or reversed (`from_port > to_port`) → condition unknown. For protocol `-1` the ports are ignored entirely (all ports) | §8.2; conservative |
| D60 | Protocol: string → lower-case; integer → decimal string (`6` ≡ `"6"`); bool, float, missing or unresolved → unknown. A literal not in `protocols` (e.g. `udp`, `icmp`, `17`, `all`) → condition false → PASS, as §8.2 states | §8.2, N5–N7 |
| D61 | `dynamic "ingress"` is an INCONCLUSIVE partial combined with the static entries by §7.5 (open static entry + dynamic → FAIL). `dynamic "egress"` is ignored. `ingress = var.x` or a non-empty attribute-form list → INCONCLUSIVE partial; `ingress = []` → no ingress | §8.2, §7.5, D16 |
| D62 | Evidence is from the deciding entry (the first entry whose outcome equals the resource outcome): `{ingress_index, from_port, to_port, protocol, cidr}`. `protocol` is reported only when it matches the configured list; `cidr` only for a valid unrestricted CIDR. PASS results carry `{}` | §8.2 evidence allow-list |
| D63 | `iam_wildcard` supported document forms, exactly as the normaliser delivers them (Phase 0): a literal string (quoted JSON or a heredoc **without** `${`/`%{`) parsed with `json.loads`, and `JsonEncoded` from a `jsonencode({...})` object literal. Everything else is INCONCLUSIVE: `Unresolved` (`data.*` → reference; heredoc with interpolation → interpolation; `file()`, `templatefile()`, `jsonencode(var.x)`, `merge(...)` → expression; `var.*`/`local.*` → reference), non-string values, invalid JSON, a document that is not an object, or no `Statement` | §8.3, I9–I11, I13 |
| D64 | Inside a supported document, `Action`/`Resource` are three-valued: a string equal to `"*"`, or a list with an element equal to `"*"` → true. A string, or a list of only strings, without one → false. An unresolved value, or a non-string literal/element, → unknown. An unresolved element beside a literal `"*"` is still true. Whitespace or other characters (`" *"`, `"**"`, `"*:*"`, `s3:*`, `arn:…:*`) are not wildcards | §8.3 "exactly equal" |
| D65 | The structure rule (missing `Effect`, `Action`/`NotAction` or `Resource`/`NotResource` → INCONCLUSIVE) applies to **every** statement, Deny included. A complete Deny statement → PASS, with or without `NotAction` | §8.3 literal reading; conservative |
| D66 | `Effect` must be exactly `"Allow"` or `"Deny"` (case-sensitive, as IAM). Any other literal (`"allow"`, `true`, …) → INCONCLUSIVE; an unresolved Effect → unknown | §8.3; conservative |
| D67 | `Statement = []` → INCONCLUSIVE (nothing to decide; no vacuous PASS). A non-object statement element → INCONCLUSIVE partial. Resource outcome = §7.5 precedence over its statements, so a malformed statement beside an Allow `*`/`*` still FAILs | §8.3, §7.5; conservative |
| D68 | Allow statement: both wildcard conditions true (and Effect known to be Allow) → FAIL; either condition **definitely false** → PASS, even with another part unresolved (same reasoning as D57); otherwise INCONCLUSIVE | §8.3 "FAIL only when" |
| D69 | `aws_iam_role` is excluded from the runner's existence guard (`result_types`). With an `inline_policy` block (static or `dynamic`) → INCONCLUSIVE "inline role policy not analysed", whatever its existence; without one → no result, even if its `count`/`for_each` is unknown. A type in the control's `resource_types` that has no entry in `policy_attributes` (and is not `aws_iam_role`) → INCONCLUSIVE "not analysed" | §8.3, I14, I15 |
| D70 | Evidence: `{statement_index, effect, action, resource}` from the deciding statement. `effect` only as `Allow`/`Deny`; `action`/`resource` only as the literal `"*"` (FAIL). PASS and document-level INCONCLUSIVE → `{}`. Explanations name statements by index and never quote document contents (no JSON error text, Sid, Condition or ARNs) | §8.3 evidence allow-list |
| D71 | `generic_password_assignment` also matches HCL object-attribute forms: a quoted name (`"password" = "…"`) and `:` as the assignment (`{ password : "…" }`). Both are assignments in HCL; missing them would be a false PASS | §8.4 "assigned to names like"; conservative (no false PASS) |
| D72 | Only `${` excludes a literal (S4, §8.4). A lone `$` (`"pa$$w0rd"`) or a `%{…}` directive does not; such literals match. The draft regex in §4.4 excluded every `$`, which would have hidden `pa$$w0rd`; the table now shows the implemented form | §8.4; conservative |
| D73 | "Non-empty" means length > 0: a whitespace-only literal (`" "`) matches | §8.4; conservative |
| D74 | Lines are split on LF only, with a trailing CR stripped, so numbering matches the parser's and CRLF files keep correct line numbers (Python `splitlines()` would also split on form feed, U+2028, …). Comments of every style (`#`, `//`, `/* */`, including multi-line) are scanned because the raw text is scanned | §8.4 |
| D75 | `resource_address` uses `ScanContext.filename` as given. The caller (the Phase 5 upload pipeline) supplies the **sanitised** filename (§12); the evaluator never sees the raw upload name. No match → one PASS at `<filename>` with the exact §8.4 caveat, evidence `{}`, `source_location = null` | §8.4, §12 |
| D76 | Results are ordered by line, then by column. A value matched by two sets (e.g. `password = "AKIA…"`) gives one result per set; the same set matching twice on a line gives two results. A private-key block gives one result at its `BEGIN` line. Explanations come from a fixed template ("pattern set X matched at line N; the value is redacted") | §8.4, S7, S8 |
| D77 | S10 is verified before the Phase 5 pipeline exists: engine results for every implemented seeded control are persisted with `persist_completed_scan` and read back through `GET /api/scans`, `/{id}` and `/{id}/findings`. Every API body, every row of every table and every captured log record (DEBUG and above) is checked for the raw secrets and every source line of 12+ chars. Lines identical to seeded control metadata are excluded, and the exclusion is pinned to exactly one line. Phase 5 will rerun the same assertions through `POST /api/scans` | S10, A14 |
| D78 | `related_resource` `result_types = {anchor_type}`: the runner's existence guard applies to anchors only. An anchor with `for_each`, a non-literal `count` or a duplicate address → one INCONCLUSIVE at its address. `count = 0` → excluded, so a companion referencing it targets "a bucket not in the file" and is ignored. Companions reach the evaluator with their existence flag | §8.5 "exactly once", §7.3 |
| D79 | File-wide uncertainty applies when the anchor's result is PASS **or came from `on_missing`** (including `on_missing = FAIL`, B8, B11); a FAIL from a declaration is kept (§7.5, B9). The orphan-literal rule for nameless anchors uses the same condition, so a nameless anchor with a declared FAIL (e.g. inline `acl = "public-read"`) stays FAIL | §8.5 unresolved-companion sentence, applied uniformly |
| D80 | A companion `bucket` that is not an exact `aws_s3_bucket.<name>.id`/`.bucket` reference or a string literal is an **unresolved companion**: `var.`/`local.`/`module.`/`data.` references, `"${aws_s3_bucket.b.id}"` (interpolated string; the normaliser keeps no ref), `null`, a missing `bucket`, and a reference to an in-file anchor through another attribute (`aws_s3_bucket.b.arn`). A reference to `aws_s3_bucket.<name>` not in the file is ignored (B12) | §8.5 "never guessed" |
| D81 | A literal companion name equal to the literal `bucket` of **more than one** anchor cannot be associated safely: each of those anchors gets INCONCLUSIVE unless already FAIL | §8.5 "never guessed"; conservative |
| D82 | Every companion matched to an anchor, confirmed or unknown-existence, counts towards "more than one same-type companion" → INCONCLUSIVE "conflicting configuration"; conflicting companions are not evaluated individually. A matched unknown-existence companion is not evaluated; it adds an INCONCLUSIVE part (B13), so a declared FAIL elsewhere still wins. A literal-name match with unknown existence is treated like a reference match | §8.5; conservative |
| D83 | "Declared inline": `value_in_fails` → the attribute key is present (even unresolved or null); `all_true` → any listed attribute is present; `present` → a non-empty list of blocks → PASS. An explicit `= []` is not declared. A `dynamic` block of that name, or any other form → INCONCLUSIVE declaration | §8.5 step 1 |
| D84 | `value_in_fails` compares exact strings (no case folding, D14). A non-string literal → INCONCLUSIVE. `all_true` requires the literal `true`: `false` or missing → FAIL; `"true"`, `1`, `null` or unresolved → INCONCLUSIVE; FAIL dominates within a companion | §8.5 check kinds, D13, D14 |
| D85 | `present`: two matched companions → "conflicting configuration" INCONCLUSIVE, and an unresolved companion still turns PASS into INCONCLUSIVE. "Any declaration → PASS" is applied among definite declarations only (conservative reading of §8.5 step 4) | §8.5; conservative |
| D86 | Evidence `{anchor, declarations: [{source, kind, attribute, outcome, observed_value}]}`. `source` = `"inline"`, the companion address, or the companion **type** for a conflict entry. `observed_value` is only a configured failing value (FAIL), a bool (`all_true`), or null; a non-failing literal such as `"private"` is never echoed. Explanations name attributes, addresses and types only | ARCHITECTURE §3 evidence table |
| D87 | B23 is split by component. The engine part (three buckets, two FAIL results, aggregate FAIL; each FAIL gets one Finding by the §13.2 invariant) is tested here. "Counted once in the score" is risk scoring (§10) and is tested with the Phase 5 scorer | Appendix A row spans engine and scoring |
| D88 | Pipeline = `app/services/scans.py::run_scan` (validate → decode → parse → normalise → `run_control` per ACTIVE control → `aggregate_controls` → `risk_summary` → `build_snapshot` → `persist_completed_scan`). The route is `async`: it reads the already-parsed form (cached by Starlette) only to require **exactly one** `file` part, then runs the synchronous pipeline in the threadpool. The source is registered with `sensitive_values` while held | §12, ARCHITECTURE §2 |
| D89 | Display score rounds **half up** (`Decimal` `ROUND_HALF_UP`): 12.5 → 13. Python's `round()` would give 12 (banker's rounding) and under-report risk. The exact float is stored in `scans.risk_score` | §10 "rounded to the nearest integer"; conservative |
| D90 | `summary_json` = the 201 body without `scan_id`: risk fields (score, display, numerator, denominator, included/excluded counts, outcome counts per control, coverage `{conclusive, applicable, ratio, display}`, highest failed severity), `skipped_count`, `affected_resources_by_control` (count of FAIL results), `aggregates[]` (`control_key, name, severity, weight_used, outcome, result_counts, affected_resources`), `skipped[]`, policy and source metadata, timestamps. A FAILED scan stores status, error code, metadata and `risk_score = null` | §10, §12, D3 |
| D91 | `highest_failed_severity` is the string `"None"` when nothing failed (as §10 and R4 display it). Coverage `display` is `"x of y applicable controls conclusively assessed"` or `"N/A"` when y = 0 | §10, U2, U3, R3 |
| D92 | The snapshot lists **every** control of the policy with `status_at_scan`; `weight_used` is set for evaluated controls and `null` for skipped ones. It also records `policy.created_at/updated_at`, the settings in force (severity weights, effective upload limit and its source), and is detached by a JSON round-trip. A FAILED scan also gets a snapshot (D5) | §13.1 |
| D93 | `sha256` and `byte_size` describe the uploaded bytes **including** a leading BOM. Only a leading UTF-8 BOM is stripped before decoding; a U+FEFF elsewhere is ordinary text | §12, U7 |
| D94 | Extension rule: the basename ends with `.tf` case-insensitively **and** has a non-empty stem (`.tf` alone → `INVALID_EXTENSION`). A missing filename → `INVALID_EXTENSION` | §12, U4, U5 |
| D95 | A multipart part with `filename=""` is not a file for Starlette, so the request has no file → 422 `VALIDATION_ERROR`. Two `file` parts → 422 `VALIDATION_ERROR` ("exactly one file"). Neither creates a row | §12 "exactly one file" |
| D96 | `UploadLimitMiddleware` (`app/core/upload_limit.py`) is spike design v2. The limit is read **per request** (env `MAX_UPLOAD_BYTES`, else the stored setting), in a worker thread. It matches `POST /api/scans` with or without a trailing slash. Malformed multipart is passed through to the app's own validation. The handler re-checks the decoded size | §12, D4, D27, U8 |
| D97 | Findings: `title` = control name, `description` = control description, `severity`, `weight_used` = the control's `risk_weight` at scan time, `remediation`, `status = OPEN`; one per FAIL result, never collapsed. An evaluator exception or an invariant violation → 500 `INTERNAL_ERROR` with nothing persisted (D6) | §9, §13.2 |
| D98 | Leak tests check every stripped source line of 12+ characters, excluding lines that appear verbatim in seeded control/policy metadata (e.g. remediation "Set encrypted = true"). Each test pins its exact excluded set (`tests/helpers.py::leak_check_lines`) so the check cannot silently weaken | §15 |
| D99 | `GET /api/scans/{id}` returns `aggregates` recomputed from the stored rows and the snapshot's evaluated controls (falls back to the rows' control keys when a scan has no snapshot) next to the stored `summary`; a test asserts they are equal | §13.2 "computed deterministically from the stored results" |
| D100 | Golden fixtures are scanned through `POST /api/scans` with the fixture's own file name (so secret addresses read `insecure.tf:<line>`). They are compared **exactly** under all three seeded policies: the full (control, resource, outcome) set with no extras, aggregates, findings, numerator/denominator, score, display, highest failed severity and coverage. The AWS-BASELINE/AWS-STORAGE expectations are the AWS-PRODUCTION results filtered to the policy's controls (§11 data), with scores derived by hand | §16.1, §16.2 |
| D101 | `expected_results.json` was written by hand before the golden tests first ran. Each result cites the Appendix A row or section that fixes it (`rule`), and a self-consistency test re-derives every aggregate from the listed results by §9 and checks findings = FAIL results | Prompt 13 "derive, not run" |
| D102 | `ambiguous.tf` uses a `for`-expression inside `jsonencode` as its unsupported form (Phase 0 sample `je_for_expr`). Under the per-companion-type orphan rule (§8.5), its orphan literal `aws_s3_bucket_public_access_block` makes only TF-AWS-S3-PUBLIC-BLOCK INCONCLUSIVE (B11); TF-AWS-S3-PUBLIC-ACL stays `on_missing` PASS (B16). Its unresolved SSE companion turns ENCRYPT-INTENT's `on_missing` FAIL into INCONCLUSIVE (B8 rule) | §8.5 |
| D103 | Appendix A coverage is computed statically (`tests/appendix_coverage.py`): rows from the Appendix A section only (115 rows; the §17 P0–P2 table is not Appendix A); a row is covered when its ID is a separate token in a test function name or docstring. `tests/test_appendix_a_coverage.py` fails on any uncovered row, on a stale `docs/APPENDIX_A_COVERAGE.md`, and on any `skip`/`xfail` in the tests. At generation time all 115 rows are covered by name | §16.2 |
| D104 | A secure-fixture `ingress` open to `0.0.0.0/0` on 443 is deliberate. It shows that "other port open" is PASS (N12), so "secure" means "every seeded control passes", not "no public exposure" | §16.1, N12 |
| D105 | Dashboard boundary (L10) is stricter than §14.2's minimum. dashboard/ may not import sqlalchemy, sqlite3, app.models, app.core.database, app.services, **any module whose path names a session**, or anything from the backend package `app` at all. Only `dashboard/api_client.py` may import an HTTP library. API-only is then a property of the code, not a convention | §14.2, L10 |
| D106 | Evidence is re-filtered in the dashboard against an explicit allow-list of every key the evaluators emit (`dashboard/views.py::EVIDENCE_KEYS`; `declarations` items limited to source/kind/attribute/outcome/observed_value). Only scalars are kept, truncated at 128 chars. Unknown keys are dropped, never shown. This is defence in depth on top of backend redaction | §7.2, §15 |
| D107 | API errors are shown as `**CODE**: message` from the structured `{"error": {...}}` body only. A non-structured body is never echoed: it is reported as `UNEXPECTED_RESPONSE`. A transport failure is reported as `API_UNREACHABLE`. Both are dashboard-side codes, never sent by the API and not part of the §13 catalogue. A malformed parameters JSON is reported locally before any API call | §13, §14.2 |
| D108 | Risk gauge: Plotly angular indicator, range 0–100, neutral track with no coloured bands. The bar takes the colour of the highest failed severity, and a text badge beside it names that severity (colour never carries meaning alone). When the score is N/A the gauge is empty and reads "N/A" rather than 0. Outcome counts are a horizontal bar per outcome in fixed order FAIL, INCONCLUSIVE, PASS, NOT_APPLICABLE. Bars use status colours (critical, warning, good, neutral) and carry their name and count | §10, §14.2 |
| D109 | The dashboard binds to 127.0.0.1 through both `make dashboard` and `.streamlit/config.toml`. It reads `API_BASE_URL` (default http://127.0.0.1:8000). Dashboard tests drive `dashboard/app.py` with Streamlit AppTest against a real uvicorn server on 127.0.0.1 | §14.2, §15 |
| D110 | The upload handler closes its file and **every** file part of the form in a `finally`, on success, on validation and parse errors and on the two-files rejection. It does not rely on the framework's teardown. The uploaded file name is display data only (D7): no filesystem path is ever built from it, and the only buffer is Starlette's anonymous `SpooledTemporaryFile` (assumption 3). The app itself needs no temp file, so §7's "generated temp names" is satisfied by having none | §7 upload rules, §15 path traversal |
| D111 | Global redaction (`scrub_text`) also masks the value of a secret-named assignment inside free text (`password = "x"`, `api_key: x` → `password = ********`). It uses the same name pattern as evidence keys. Found in the Phase 8 pass: before this, a careless evaluator explanation could carry such a value through the runner. Built-in evaluators never did (their explanations are fixed templates) | §15 global redaction |
| D112 | The README documents configuration by who actually reads it. `.env` is read only by the API (`DATABASE_URL`, `MAX_UPLOAD_BYTES`). The dashboard reads `API_BASE_URL` from the process environment. Bind host/port are Make variables (`API_HOST`/`API_PORT`, `DASH_HOST`/`DASH_PORT`). `.env.example` names the dashboard bind `DASHBOARD_HOST`/`DASHBOARD_PORT`, and `test_env_example_documents_required_variables` pins that name. It is documentation only and is left unchanged in this docs-only step; the mismatch is reported to the user | §19 README |
| D113 | Dashboard verdict (fixes a §9 gap found in the Prompt 17 audit: `ambiguous.tf`, with 8 of 10 controls INCONCLUSIVE and none failed, was shown with a green "No failed controls" badge and a green "No findings: no control failed" message). Every risk panel now opens with one plain-language verdict from `views.assessment_banner`: any FAIL → error ("x control(s) failed", plus a note when some are also INCONCLUSIVE); otherwise any INCONCLUSIVE → warning "Incomplete assessment: this is not a clean result"; otherwise any PASS → success; otherwise info "Nothing was assessed". With nothing failed but INCONCLUSIVE controls present, the severity badge is amber and reads "No failed controls · assessment incomplete", the gauge bar is never the good-green, and the gauge title says "partial: x of y controls conclusive". The empty-findings message is a warning, not a success, in that case. History gains an "Assessment" column with the same rules. Presentation only: scores, outcomes, API and evaluators are unchanged | §9, §10, §14.2 |
| D114 | Dashboard design system and application shell. Tokens live in `dashboard/theme.py`: one light theme; neutrals; primary `#1D4ED8`; accessible chart fills (≥ 3:1 on the page and surface colours); (background, text) pill pairs for outcomes, severities and lifecycle states (≥ 4.5:1, WCAG AA). This replaces the D108 colours, which failed AA (HIGH 2.46:1, PASS 3.03:1, LOW 3.45:1, CRITICAL 4.41:1). The tokens are mirrored in `.streamlit/config.toml` `[theme]`, and a test keeps the two in step. Components live in `dashboard/ui.py`: pill, outcome/status/severity pills, KPI card, brand, API status. They are pure functions, and every dynamic value is `html.escape`d, because they are rendered with `unsafe_allow_html`. Navigation stays one sidebar radio keyed `page`, so in-app links and existing tests keep working. It lists the screens in workflow order (Dashboard, New Scan, Results, History, Controls, Policies), each with an icon and a caption naming its group (Overview / Assess / Configure). The sidebar shows an API connection pill from `GET /health`, the API URL, the local-only warning and an outcome glossary. Every screen has a header, a one-line purpose and a "How this page works" expander. Spec section references (§) are removed from user-facing text. Tests compute the contrast ratios, check escaping, and check that no colour is hard-coded outside `theme.py`. API, evaluators and scoring are unchanged | §14.2, §15 |
| D115 | New Scan and Results redesign. **New Scan** is three numbered steps. (1) Policy: a preview from `GET /api/policies` and `GET /api/controls` lists the ACTIVE controls by severity with their total weight, and names the skipped ones. A policy with no ACTIVE control shows a warning and disables Run, instead of waiting for `POLICY_NO_ACTIVE_CONTROLS`. (2) Upload: the rules are stated, with the effective limit from `GET /api/settings`. `ApiClient.get_settings` was added; the endpoint already existed, so the API is unchanged. (3) Run: a spinner shows while the scan runs, and the last result is kept in `st.session_state["new-scan-result"]`, so it survives reruns until the next scan. A rerun never repeats the scan. **Results** shows a scan-identity caption (id, file, policy, time, short SHA-256), the verdict and the risk panel, then four tabs in this order: Control outcomes (aggregate, with skipped controls), Resource results (filters: outcome, control, resource substring), Findings (filters: severity, control; most severe first, natural order so `f.tf:4` comes before `f.tf:37`), and How the score is calculated (formula with numbers, plus a per-control table of how each snapshotted weight enters the formula). The order keeps aggregate and resource-level results separate and visible first. Findings are shown once, as expanders with title, description, resource, severity, weight, evidence and remediation; the separate findings table was removed. Evidence is shown as a labelled Markdown list (`views.evidence_markdown`) built from the same allow-list (D106), with every value in a literal code span. User-defined text is Markdown-escaped (`views.md_escape`). Timestamps are shown as `YYYY-MM-DD HH:MM UTC` (`views.format_timestamp`). Presentation only: scores, outcomes and evaluators are unchanged | §10, §12, §14.2 |
| D116 | Controls and Policies redesign. **Controls:** the filters read "All …" when empty. The selected control is shown first (status and severity pills, description, evaluator, resource types, weight, the policies that use it, remediation), then an "Edit this control" expander. The edit form's status offers only ACTIVE and INACTIVE (`views.control_status_options`). ARCHIVED is reachable only through the archive action, which the API already enforced with `INVALID_STATUS_TRANSITION`; the UI no longer offers a choice that always fails. Risk weight is capped at 1000 in the UI, matching the API schema. A per-evaluator hint names the parameter fields (`ui.PARAMETER_HINTS`), and a test checks it against `app.schemas.evaluator_params`. **Archiving needs an explicit confirmation:** "Archive this control…" leads to a warning that archiving is permanent, then "Yes, archive it" or "Cancel". An ARCHIVED control is read-only, with no form and no archive button. This aligns the UI with its own message. The API still accepts metadata edits on archived controls (§5 does not forbid them); the dashboard simply does not offer them. **Policies:** the table shows control counts, ACTIVE counts and "Ready to scan". The policy being edited shows its status pill and a warning when it has no ACTIVE control. The control picker leaves out ARCHIVED controls unless the policy already contains them (§6, `views.policy_control_options`), so the UI no longer offers a choice that returns `CONTROL_ARCHIVED`. A new policy key is checked locally against `^[A-Z0-9-]{3,64}$` before the API is called. Setting a policy to ARCHIVED requires a confirmation checkbox. An ARCHIVED policy is read-only. All other validation stays with the API, and its structured error is shown as is (D107). After a successful save or archive, the page reruns and shows the message, so the lists are never stale (`flash`) | §5, §6, §14.2 |
| D117 | Dashboard and History redesign. **Dashboard:** a KPI row, built from existing endpoints, shows scans run (completed / failed to parse), findings in the latest completed scan (the sum of `affected_resources_by_control`, which equals one finding per FAIL result), ACTIVE controls, and policies ready to scan. With no scans, a "Getting started" section has three steps and buttons to Controls, Policies and New Scan, and points to the sample fixtures. When the newest scan FAILED to parse, the Dashboard says so in a warning and shows the **latest completed** scan instead (`views.latest_completed`), titled "Latest completed scan". A failed parse is never shown in place of a result, and never hides the last real one. A "Recent scans" table (5 newest, with the verdict) links to History. No cross-scan score trend is drawn: scores under different policies are not comparable, and scan comparison is P1 (§17). **History:** filters by status, policy and a case-insensitive file-name substring; formatted timestamps. The detail view shows status and verdict pills, and explains a FAILED scan. The snapshot is shown as readable tables: an overview (scan, file, size, SHA-256, policy, skipped controls, default weights, upload limit and its source, app and parser versions) and the controls at scan time next to their **current** weight, severity and status, with "Changed since this scan". That second table makes the §13.1 / §20 step 8 snapshot integrity visible. The raw JSON stays available in an expander. Presentation only: snapshots, scores and API are unchanged | §13.1, §14.2, §20 |
| D118 | Release hygiene. Resolves the D112 mismatch without renaming anything that existing tests pin: the Makefile accepts `DASHBOARD_HOST`/`DASHBOARD_PORT` (the `.env.example` names) as aliases of `DASH_HOST`/`DASH_PORT`. Precedence: `DASH_*` (command line or environment), then `DASHBOARD_*`, then 127.0.0.1:8501. `MAX_UPLOAD_BYTES` is commented out in `.env.example`, because copying the example used to pin the limit to the environment and silently disable `PUT /api/settings` for it. `.env.example` is grouped by who reads each value (API from `.env`; dashboard and `make` from the environment or command line). The README documents the six redesigned screens, the aliases, the upload-limit precedence and the optional `watchdog`. Tests run `make -n` to prove the defaults, aliases and precedence. A README test keeps its decision-log range equal to the highest D number here. No application code changed | §18, §19, §21 |
| D119 | Optional items chosen without further input: only those needing no user decision. (1) **One shared HTTP client:** `api_client.shared_client(base_url)` (an `lru_cache`, one `httpx` pool per base URL per process) replaces a new, never-closed client on every rerun (audit C3). (2) **Create-control UI** (§14.2 optional, §4 step 1): a "New control" mode on Controls. The evaluator choice fills in a valid template (`ui.CONTROL_TEMPLATES`; a test creates all five through the API). The key is checked locally; "Use the severity's default weight" omits `risk_weight`, so the API applies the severity default (L12). Everything else is validated by the API, and its error is shown as is. The mode is off by default, so the list/edit view and its tests are unchanged. (3) **`make run`:** both servers in one terminal (`$(MAKE) -j2 api dashboard`), with the same localhost binding. **Not done, awaiting the user:** showing the sanitised parse message for FAILED scans in History (P2-1; this adds a field to the stored summary and API response, so it needs approval under the no-contract-change rule); LICENSE (P2-5; the user's choice); the Starlette `httpx` deprecation warning (P2-7; needs a dependency change, risk R-D3); `pyproject.toml` packaging (not needed for a pinned local app). The UI weight cap (P2-3) was done in D116 | §4, §14.2 |
| D120 | Two display defects seen in the demo screenshots. (1) **Coverage cut off:** the risk panel's "Conclusive coverage" metric showed the API's full sentence, which Streamlit truncated with an ellipsis. The metric now shows the figure (`views.coverage_metric`, e.g. "2 of 10") and a caption gives its meaning; with no applicable control it shows the API's "N/A". The API's `coverage` object is unchanged. (2) **Wrong upload label:** the uploader showed Streamlit's default "200MB per file" while the API enforces `effective_max_upload_bytes` (1 MiB by default). The uploader now gets `max_upload_size=views.upload_limit_mb(settings)`: the API limit in Streamlit's MB (1024 × 1024 bytes, the unit Streamlit's server uses), **rounded up**, so the dashboard never blocks a file the API would accept; the API stays the authority on the exact byte limit. If the settings cannot be read, Streamlit's default applies and the caption says "within the upload size limit". One existing assertion changed: the dashboard test now checks the metric "10 of 10" plus the caption, instead of the long sentence as the metric value | §9, §14.1 |

## 13. Traceability — Appendix A

Test files: `tests/unit/evaluators/test_<evaluator>.py`, `tests/unit/test_{normalizer,aggregation,risk}.py`, `tests/integration/test_{scans_api,controls_api,policies_api,settings_api,seed,errors,history,leakage,db_isolation}.py`, `tests/architecture/test_dashboard_boundary.py`. Each row ID appears in a `pytest.param(..., id="<ID>")` or a docstring. A meta-test (`tests/test_appendix_a_coverage.py`) parses REQUIREMENTS Appendix A and fails if any ID is missing from `tests/`.

### A.1 Network exposure → `app/engine/evaluators/network_exposure.py`
| ID | Decided by | Test file |
|---|---|---|
| N1, N2, N3, N4, N5, N6, N17 | `_entry_exposes()`: protocol match, port overlap, `prefixlen == 0` | `tests/unit/evaluators/test_network_exposure.py` |
| N7, N8, N9, N10, N11, N12 | `_entry_exposes()` returns False; egress never read | same |
| N13, N16 | `_entry_exposes()`: unresolved / invalid CIDR → INCONCLUSIVE | same |
| N14 | `base.precedence()` (§7.5) | same |
| N15 | `DynamicBlock("ingress")` check | same |
| N18, N19 | unsupported rule-type branch; N19 aggregate via `aggregation.aggregate()` | same + `tests/unit/test_aggregation.py` |
| N20 | `evaluators/base.py` existence guard | same |
| N21 | `aggregation.aggregate()` (no results → NOT_APPLICABLE) | `tests/unit/test_aggregation.py` |
| N22 | registry runs two network controls with different `port` | `test_network_exposure.py` |

### A.2 IAM wildcard → `app/engine/evaluators/iam_wildcard.py`
| ID | Decided by | Test file |
|---|---|---|
| I1, I2, I3, I4, I5, I6, I7, I8, I12 | `_evaluate_statement()` + precedence | `tests/unit/evaluators/test_iam_wildcard.py` |
| I9, I10, I11, I13 | `_extract_document()` (data ref / interpolated heredoc / invalid JSON / jsonencode) | same (+ `test_parser_contract.py` for I13 form) |
| I14, I15 | role branch; I15 aggregate via `aggregation.aggregate()` | same |

### A.3 Secret pattern → `app/engine/evaluators/secret_pattern.py`, `app/engine/redaction.py`
| ID | Decided by | Test file |
|---|---|---|
| S1, S2, S6, S7, S8 | pattern sets + masking | `tests/unit/evaluators/test_secret_pattern.py` |
| S3, S4, S5 | `generic_password_assignment` exclusions | same |
| S9 | no-match PASS with caveat | same |
| S10 | redaction boundary + log filter | `tests/integration/test_leakage.py` |

### A.4 Attribute match → `app/engine/evaluators/attribute_match.py`
| ID | Decided by | Test file |
|---|---|---|
| A1, A2, A5, A6, A8 | operator compare | `tests/unit/evaluators/test_attribute_match.py` |
| A3, A7, A9 | `on_missing` | same |
| A4 | `Unresolved` → INCONCLUSIVE | same |
| A10, A11, A12, A13 | `normalizer` count/for_each + base existence guard; A10 aggregate | `tests/unit/test_normalizer.py` + `test_attribute_match.py` |
| A14 | evidence allow-list + separate secret control | `tests/integration/test_leakage.py` |

### A.5 S3 related resources → `app/engine/evaluators/related_resource.py`
| ID | Decided by | Test file |
|---|---|---|
| B1, B10, B16, B22 | `on_missing` branch | `tests/unit/evaluators/test_related_resource.py` |
| B2, B3, B6 | matching (`.id`, `.bucket`, literal) + `all_true` | same |
| B4, B5 | `all_true` missing / unresolved flag | same |
| B7 | conflicting companions | same |
| B8, B9 | unresolved-companion rule + FAIL precedence | same |
| B11 | orphan literal companion vs nameless anchor | same |
| B12 | ref to an anchor not in the file ignored | same |
| B13 | unknown-existence matched companion | same |
| B14 | no anchors → NOT_APPLICABLE | same + `test_aggregation.py` |
| B15, B17, B18, B19 | `value_in_fails` inline/companion + step 4 combine | same |
| B20, B21 | `present` | same |
| B23 | aggregation + risk distinct counting | `tests/unit/test_risk.py` |

### A.6 Uploads, scans and scoring → `app/core/upload_limit.py`, `app/services/scans.py`, `app/engine/aggregation.py`, `app/engine/risk.py`
| ID | Decided by | Test file |
|---|---|---|
| U1, U4, U5, U6, U7 | `scans.validate_upload()` | `tests/integration/test_scans_api.py` |
| U8 | `UploadLimitMiddleware` | same (asserts the form parser was never invoked) |
| U9 | `parser.parse()` → FAILED scan | same |
| U10, U11, U12 | `scans.validate_policy()` | same |
| U2, U3 | aggregation + risk (N/A rules) | same |
| R1, R2, R3, R4, R6 | `risk.compute()` + `aggregation` | `tests/unit/test_risk.py` (+ R6 skipped via API in `test_scans_api.py`) |
| R5 | snapshot `weight_used` | `tests/integration/test_history.py` |

### A.7 Lifecycle and API → `app/services/{controls,policies,settings}.py`, `app/seed/`, `app/core/errors.py`
| ID | Decided by | Test file |
|---|---|---|
| L1, L2, L3, L6 | `controls.update()` | `tests/integration/test_controls_api.py` |
| L4, L5, L7 | `policies.create/update()` | `tests/integration/test_policies_api.py` |
| L8 | `seed.run()` idempotency | `tests/integration/test_seed.py` |
| L9 | `errors.validation_handler` | `tests/integration/test_errors.py` |
| L10 | AST import scanner | `tests/architecture/test_dashboard_boundary.py` |
| L11, L12 | settings seed + `controls.create()` default weight | `tests/integration/test_settings_api.py` |
| L13 | pytest temp-DB fixture | `tests/integration/test_db_isolation.py` |

## 14. Questions and their status

| # | Question | Default / status |
|---|---|---|
| Q1 | "Tagle Tag summary" (§2, §19) is undefined. What is it? | **Open.** No definition was given, so it has not been produced. It is not claimed in the README |
| Q2 | Your step numbering (Steps 2–15) vs §17 phases. Please confirm the mapping. | I follow your step prompts as given. Default applied: the plan was approved as a whole (Prompt 4); not answered separately |
| Q3 | D13 and D14 are stricter than Terraform semantics (`null`, `"true"`, `"22"`, `count = "1"` → INCONCLUSIVE). Accept? | Accept (spec: INCONCLUSIVE over PASS). Default applied: the plan was approved as a whole (Prompt 4); not answered separately |
| Q4 | D26 upper bound of 10 MiB for `max_upload_bytes` is my choice. Accept? | Accept. Default applied: the plan was approved as a whole (Prompt 4); not answered separately |
| Q5 | Do I keep the 16 KiB multipart framing allowance for the body cap (D4)? | Accept. Default applied: the plan was approved as a whole (Prompt 4); not answered separately |

## 15. Explicit assumptions

1. The pinned versions are those installed during the spike (`python-hcl2==8.2.0`, `fastapi==0.168.0`, `starlette==1.10.0`, `python-multipart==0.0.34`, `pydantic==2.14.4`, `uvicorn==0.56.0`, `httpx==0.29.0`). The remaining packages were pinned in Phase 1 (§16). plotly 7.2.0 and narwhals 2.31.0 were added in Phase 7 (§26).
2. Only resource blocks are evaluated. `data`, `module`, `variable`, `locals` and `provider` blocks are ignored by resource controls but are included in the raw-source secret scan.
3. Application code never writes uploads to disk and needs no temp file (§12). Starlette's `UploadFile` uses a `SpooledTemporaryFile` with a 1 MiB rollover threshold. **Verified in Phase 5** (`test_one_mib_upload_is_not_spooled_to_disk`): a 1 MiB upload does not roll over. **Limitation:** if `MAX_UPLOAD_BYTES` is raised above 1 MiB (up to 10 MiB, D26), Starlette, not application code, spools larger files to an anonymous temporary file that it deletes on close.
4. "Unrestricted CIDR" is exactly `prefixlen == 0` (§8.2). Wide but non-zero prefixes (e.g. `0.0.0.0/1`) are PASS.
5. Secret pattern sets are the named regexes in §4.4. Their behaviour is fixed by S1–S9 tests, not by a claim of completeness.
6. Single-user, local SQLite; no concurrency guarantees beyond SQLite defaults.
7. The app version comes from `APP_VERSION` or the `git rev-parse --short HEAD` output computed at startup (read-only; null if unavailable).

## 16. Phase 1 record

**Pinned versions** (`requirements.txt`, direct dependencies, Python 3.12.16): python-hcl2 8.2.0, lark 1.3.1, fastapi 0.168.0, starlette 1.10.0, uvicorn 0.56.0, python-multipart 0.0.34, pydantic 2.14.4, pydantic-settings 2.16.4, SQLAlchemy 2.1.10, streamlit 1.68.0, httpx 0.29.0, pytest 9.2.0. `pip install --dry-run -r requirements.txt` resolved cleanly and `pip check` reported no broken requirements. Transitive dependencies are not pinned; CI resolves them fresh (risk R-D2).

**Implemented:** `app/core/{config,logging,database,errors}.py`, `app/engine/parser.py` (sanitised `ParseFailure`, raised outside the `except` block so `__cause__` and `__context__` are `None`; resource line map from `parses_to_tree`), `app/main.py` (factory + `/health`, create_all in lifespan), `app/version.py`, `dashboard/app.py` (health-check skeleton over HTTP), `Makefile`, `.env.example`, `.gitignore`, `pytest.ini`, `.github/workflows/tests.yml`.

**Additional risks observed**

| ID | Risk | Mitigation |
|---|---|---|
| R-D2 | Transitive dependencies are not pinned, so CI may resolve newer sub-dependencies | Accept for P0; if CI diverges, add a `constraints.txt` from `pip freeze` |
| R-D3 | Starlette 1.10 emits `StarletteDeprecationWarning`: TestClient with `httpx` is deprecated in favour of `httpx2` | Warning only; tests pass. Revisit if a future pin breaks it |

## 17. Phase 2 record

**Implemented:** `app/engine/normalizer.py` (`Resource`, `Unresolved`, `DynamicBlock`, `JsonEncoded`, `Block`, `NormalizedDocument`, `normalize`, `normalize_value`), `parser.parse_value_expression` (sanitised `tmp = <expr>` re-parse), the `app/engine/evaluators/` package placeholder, and the architecture test barring raw parser output from evaluators.

**Contract samples:** `tests/fixtures/parser_contract/` holds copies of all 15 spike inputs. `tests/unit/test_normalizer.py` has one contract test per sample plus a guard test that fails if a sample is added without one.

## 18. Phase 3 record

**Implemented:**
- `app/models` (7 tables; CHECK constraints on severity, status, outcome and weight; `findings.control_result_id` UNIQUE NOT NULL; foreign keys enforced)
- `app/schemas/{api,evaluator_params}.py`, `app/engine/registry.py` (an explicit `MappingProxyType`)
- `app/seed/{data,run}.py`
- `app/services/{controls,policies,settings,scan_persistence}.py`
- Routes for controls, policies, settings and scan history
- Seeding runs in the lifespan after `create_all`

**Invariant verified by mutation:** with `assert_finding_invariant` replaced by `pass`, four tests failed: the mandatory FAIL-without-Finding test, finding-on-non-FAIL, partial-violation rollback, and the API-level `INTERNAL_ERROR`. The duplicate-Finding test still passed, as expected, because the database UNIQUE constraint rejects it on its own. The check was then restored.

## 19. Phase 4 record — `attribute_match`

Test-first: `tests/unit/evaluators/test_attribute_match.py` (A1–A14 plus edge cases), `tests/unit/test_aggregation.py` and `tests/unit/test_redaction.py` were written and run before any implementation. The first run failed at collection (`ModuleNotFoundError: app.engine.aggregation` / `app.engine.redaction`).

Implemented: `app/engine/{results,aggregation,redaction,runner}.py` and `app/engine/evaluators/attribute_match.py`, registered in `REGISTRY`.

**Mutation checks:**
- Disabling secret-name masking failed 6 tests.
- Removing the global redaction pass from the runner failed 2 tests (AWS-key masking, truncation).

Both mutations were reverted before the final run.

## 20. Phase 4 record — `network_exposure`

Test-first: `tests/unit/evaluators/test_network_exposure.py` (N1–N22 plus 64 edge-case tests; 86 in total) was written and run before the implementation. The first run gave 86 failures with `NotImplementedError: evaluator not implemented: network_exposure`. After implementation (`app/engine/evaluators/network_exposure.py`, registered in `REGISTRY`), all 86 passed.

**Mutation checks** (both reverted):
- Replacing the `ipaddress` prefix-length check with string comparison failed 3 tests: N17 `0.0.0.1/0`, `0::/0` and `::1/0`.
- Letting INCONCLUSIVE dominate FAIL failed 3 tests: N14, open + dynamic, and the leakage test's expected outcomes.

## 21. Phase 4 record — `iam_wildcard`

Test-first: `tests/unit/evaluators/test_iam_wildcard.py` (I1–I15 plus edge cases; 67 tests) was written and run before the implementation. The first run gave 67 failures with `NotImplementedError: evaluator not implemented: iam_wildcard`. After implementation (`app/engine/evaluators/iam_wildcard.py`, registered in `REGISTRY` with `result_types`), all 67 passed.

Three tests for D69 (role with unknown existence) were added **after** the implementation, when the decision was recorded; they passed on first run. Total: 70.

**Mutation checks** (both reverted):
- Suffix match instead of exact `"*"` failed 8 tests (I4, I5 and 6 table cases).
- Treating Deny like Allow failed 4 tests (I2, the heredoc Deny sample, Deny + NotAction, and per-resource results).

## 22. Phase 4 record — `secret_pattern`

Test-first: `tests/unit/evaluators/test_secret_pattern.py` (S1–S9 plus edge cases) and `tests/integration/test_leakage.py` (S10 across results, API, DB and logs, plus the secret half of A14, completing D54) were written and run before the implementation. The first run gave 72 failed and 2 passed; 68 failed with `NotImplementedError: evaluator not implemented: secret_pattern`. The two passes were the engine-results and log leak checks, which pass trivially while the secret control produces nothing.

After implementation (`app/engine/evaluators/secret_pattern.py`, registered in `REGISTRY`), one leak test failed on a false positive: the seeded RDS remediation text contains `publicly_accessible = false`. It was fixed by excluding seed-metadata lines, with a guard test pinning that exclusion to one line. Total: 75 tests.

**Mutation checks** (both reverted):
- Emitting the raw password instead of `********` failed 21 tests, including the API and DB leak tests.
- Letting `""` match failed 2 tests (S5).

**Known limit:** the log leak test did not fail under the first mutation, because nothing on the evaluate/persist/serve path logs today. It becomes a real guard once the Phase 5 pipeline logs.

## 23. Phase 4 record — `related_resource`

Test-first: `tests/unit/evaluators/test_related_resource.py` (B1–B23 plus edge cases; 77 tests) was written and run before the implementation. The first run gave 77 failures with `NotImplementedError: evaluator not implemented: related_resource`. After implementation (`app/engine/evaluators/related_resource.py`, registered in `REGISTRY` with `result_types`), all 77 passed on the first run. The S10 leak test now also covers the three S3 controls, because it runs every implemented seeded control.

**Mutation checks** (both reverted):
- Letting file-wide uncertainty override a declared FAIL failed 3 tests (B9 and two FAIL-precedence cases).
- Ignoring conflicts (taking the first matched companion) failed 3 tests (B7, present conflict, unknown-existence conflict).

All five P0 evaluators are now registered.

## 24. Phase 5 record — scan pipeline

**Implemented:**
- `app/core/upload_limit.py`: middleware v2.
- `app/engine/risk.py`: §10.
- `aggregation.aggregate_controls`: §9 per control.
- `app/services/snapshot.py`: §13.1.
- `app/services/scans.py`: D18 validation, pipeline, FAILED-scan path, findings.
- `POST /api/scans`, plus `aggregates`/`skipped` in `GET /api/scans/{id}`.
- Middleware registration in `create_app`.

Persistence reuses `persist_completed_scan` / `persist_failed_scan` and the Phase 3 invariant unchanged.

**Tests:**
- `tests/integration/test_scans_api.py`: U1–U12, validation order, request shape, filename sanitising, middleware (honest, chunked and lying `Content-Length`; env and DB limits; route scoping; handler re-check; spool).
- `tests/integration/test_scan_pipeline.py`: R1–R4, R6, one result per pair, one Finding per FAIL, distinct-control scoring, determinism.
- `tests/integration/test_history.py`: R5, snapshot contents and immutability.
- `tests/integration/test_scan_atomicity.py`: §16.2 through the pipeline.
- `tests/unit/test_risk.py`.
- End-to-end S10 leak tests added to `test_leakage.py`.
- `test_error_catalogue.py`: the deferred set is now empty, so all 16 codes are produced.

**Test corrections during the phase** (expectations in new tests, not product changes):
- A part with `filename=""` is `VALIDATION_ERROR` (D95).
- The middleware-scope test asserts schema validation, not 200.
- A detached-session access in a test.
- Seed-metadata lines in leak checks, now pinned (D98).

**Mutation checks** (both reverted):
- Scoring per failing resource failed R2 and the multi-control test.
- Removing the middleware failed 3 tests (U8, chunked, lying `Content-Length`). The handler re-check still produced `FILE_TOO_LARGE`, but only after the multipart parser had run.

## 25. Phase 6 record — fixtures, golden tests, coverage

**Fixtures** (`tests/fixtures/`):
- `secure.tf`: 10/10 controls PASS.
- `insecure.tf`: 10/10 controls FAIL at least once; 14 findings.
- `ambiguous.tf`: 8 INCONCLUSIVE controls, 2 PASS, no FAIL.
- `expected_results.json`: derived by hand (D101).

Fixture secrets are only `AKIAIOSFODNN7EXAMPLE` and `hunter2-fake-insecure`; a test enforces this.

**Golden tests** (`tests/integration/test_golden.py`): 9 fixture×policy cases plus §16.1 contract and consistency tests. They matched the hand-derived file on the first run. The only correction was a regex in a construct-presence test, which did not account for braces inside a JSON string.

**Coverage:** `docs/APPENDIX_A_COVERAGE.md` lists all 115 rows; 0 uncovered.

**Sensitivity checks** (both reverted):
- Making unsupported rule resources PASS failed the ambiguous golden cases.
- Renaming N21's only test failed the coverage tests.

## 26. Phase 7 record — Streamlit dashboard

**Modules:**
- `dashboard/api_client.py`: the only HTTP path.
- `dashboard/views.py`: pure helpers for the allow-list, gauge, chart, tables and score explanation.
- `dashboard/app.py`: six screens (Dashboard, Controls, Policies, New Scan, Results, History).

**New pinned dependencies:** plotly 7.2.0 and narwhals 2.31.0.

**Tests:**
- `tests/unit/test_dashboard_views.py`
- `tests/integration/test_dashboard_app.py`: AppTest against a live API on 127.0.0.1.
- Extended L10 checks in `tests/architecture/test_boundaries.py`.

**Sensitivity checks (reverted):**
- Disabling the evidence allow-list failed 2 tests.
- Adding `from sqlalchemy.orm import Session` to `dashboard/app.py` failed L10.

**Live check:** uvicorn and streamlit both listened only on 127.0.0.1, and both health endpoints answered.

## 27. Phase 8 record — security and reliability pass (§15)

Each item was checked against the code and confirmed by named tests. Every test cited below exists in `tests/` and ran in the Phase 8 full-suite run.

| # | Item | Mechanism | Proving tests |
|---|---|---|---|
| 1 | Upload size limit before multipart parsing | `app/core/upload_limit.py`: buffered middleware enforces limit + 16 KiB per part before Starlette parses the form. It never trusts `Content-Length`. Handler re-check (D4, D18) | `test_U8_one_mib_plus_one_byte_is_rejected_before_multipart_parsing`, `test_oversized_chunked_upload_without_content_length_is_rejected`, `test_lying_small_content_length_does_not_bypass_the_limit`, `test_handler_recheck_rejects_oversized_data_behind_the_middleware`, `test_middleware_is_scoped_to_post_api_scans` |
| 2 | Extension and UTF-8 validation | `validate_upload`, in D18 order. `.tf` only, case-insensitive. Strict UTF-8 with a leading BOM stripped | `test_U4_other_extensions_are_rejected`, `test_U5_extension_is_case_insensitive`, `test_U7_utf8_bom_is_accepted_and_stripped`, `test_U7_bom_only_in_the_middle_is_not_stripped`, `test_extension_checked_before_emptiness_and_emptiness_before_encoding` |
| 3 | Generated temp names, cleanup in `finally` | The app writes no temp file, so none needs a name. The filename is display-only (D7). **Changed in this pass:** uploads are closed in the handler's `finally` (D110) | `test_handler_closes_every_upload_part_in_finally` (direct call, independent of framework teardown), `test_upload_is_closed_in_finally_on_every_handler_path`, `test_every_file_part_is_closed_when_two_files_are_sent`, `test_upload_filename_never_reaches_the_filesystem`, `test_one_mib_upload_is_not_spooled_to_disk`, `test_filename_is_sanitised_for_display` |
| 4 | Sanitised parser errors | `ParseFailure` carries a position only and is raised outside the `except` (no `__cause__`/`__context__`). FAILED scan with a generic message | `test_parse_error_is_sanitised_with_position_only`, `test_parse_error_does_not_chain_the_parser_exception`, `test_parse_error_traceback_text_contains_no_source`, `test_U9_parse_error_creates_failed_scan_with_sanitised_message`, `test_S10_parse_error_path_leaks_nothing` |
| 5 | No source or `raw_block` in logs, DB, API or snapshots | Source held in a local variable; `raw_block` `repr=False`, never serialised; log filter | `test_S10_end_to_end_upload_leaks_nothing_anywhere` (caplog, every API body, every DB row), `test_S10_log_records_do_not_contain_source_or_secrets`, `test_snapshot_never_contains_source_or_raw_block`, `test_raw_block_is_available_in_memory_but_not_a_dataclass_field`, `test_internal_error_message_and_log_are_generic`, per-evaluator `test_no_source_text_or_secret_values_appear_in_any_result` |
| 6 | Global redaction | `run_control` scrubs every result's evidence and explanation. **Changed in this pass:** secret-named assignments in text are masked too (D111). The dashboard re-filters evidence (D106) | `test_runner_redacts_output_of_any_evaluator`, `test_secret_named_assignments_in_text_are_masked`, `test_global_redaction_masks_secret_looking_values_in_any_attribute`, `test_secret_looking_values_are_masked_anywhere`, `test_explanation_text_is_scrubbed`, `test_S10_secret_fails_exist_and_are_masked` |
| 7 | Localhost binding | Makefile, `Settings` defaults, `.streamlit/config.toml`, dashboard default `API_BASE_URL` | `test_makefile_targets_bind_localhost`, `test_defaults_bind_localhost_and_use_sqlite`, `test_dashboard_is_bound_to_loopback_and_reads_api_base_url`, `test_no_run_configuration_binds_beyond_loopback` (6 files) |
| 8 | Strict schemas | Every request model has `extra="forbid"`. Every evaluator parameter model is `strict=True, extra="forbid"`, and the registry validates on write and at scan time | `test_every_request_schema_forbids_unknown_fields`, `test_every_evaluator_parameter_schema_is_strict_and_closed`, `test_every_write_endpoint_rejects_unknown_fields` (5 endpoints), `test_unknown_nested_parameter_field_is_rejected`, `test_strict_mode_does_not_coerce_string_booleans`, `test_put_unknown_control_and_unknown_fields` |
| 9 | Idempotent seed | The seed inserts only missing keys and never overwrites edits or re-adds removed associations | `test_L8_restart_twice_preserves_counts_edits_and_removed_associations`, `test_seed_function_is_idempotent_when_called_repeatedly`, `test_seed_inserts_only_missing_settings_keys` |

**Changes made by the pass** (commit "chore(security): complete hardening pass with verifying tests"):
- `app/api/routes/scans.py`: close uploads in `finally` (D110).
- `app/engine/redaction.py`: mask secret-named assignments in text (D111).
- New `tests/integration/test_security_hardening.py`, and new cases in `tests/unit/test_redaction.py`.

**Gap found:** `test_runner_redacts_output_of_any_evaluator` failed on the first run. A deliberately leaky evaluator's explanation `password = "hunter2-fake-leak"` passed through the runner unmasked. No built-in evaluator produced such text, so no stored data was affected. D111 fixes it.

**Sensitivity checks** (each reverted):
- Removing the masking line failed 5 tests.
- Removing the `finally` close failed the 3 direct-call tests.
- The HTTP-level close tests alone did **not** fail, because FastAPI also closes uploads in its teardown. This is why the direct-call test exists.

**Documentation:** `README.md` was written to §19 (D112). This document was finalised: decision log D1–D112 in numeric order, §8 and §9 updated to the implemented state, and §14 question status recorded.

**Not yet done**, because it belongs to later steps:
- screenshots (demo step);
- the GitHub Actions run (first push at Step 15);
- the presentation;
- the "Tagle Tag summary" (Q1 is still undefined).

## 28. Product improvement phase — plan and records

Approved in Prompt 18 on the basis of the Prompt 17 audit. The foundation (Phases 0–8) is unchanged. These steps improve correctness of presentation, usability, accessibility and release hygiene. Rules that apply throughout:
- Streamlit stays, and the dashboard reaches the backend only through `dashboard/api_client.py`.
- Evaluators, risk calculation, API contracts and the schema stay unchanged unless a verified defect requires a change, and that change is approved first.
- No test is weakened.
- Each step ends with a full-suite run. It is committed only with a commit message the user has approved. Nothing is pushed.

| Step | Scope | Audit items | Status |
|---|---|---|---|
| PI-1 | §9 verdict: an INCONCLUSIVE scan is never presented as clean | P0-1 | Implemented (D113) |
| PI-2 | Design-system foundation: theme, accessible status/severity colours (≥ 4.5:1, tested), `dashboard/ui.py` components with escaped HTML, grouped navigation, page headers and help text, no § references in the UI | P1-1, P1-7 | Implemented (D114) |
| PI-3 | New Scan and Results: persistent result, spinner, policy preview and upload rules; Results tabs (Findings / Control outcomes / Resource results / Score), findings shown once, evidence as a key/value table, filters | P1-4, P1-5 | Implemented (D115) |
| Gate A | User review in a browser | | |
| PI-4 | Controls and Policies: no ARCHIVED in the status list, archive confirmation, correct archived-control text; archived controls left out of the policy picker; key-format hint; warning when a policy has no ACTIVE control | P1-2, P1-3 | Implemented (D116) |
| PI-5 | Dashboard and History: KPI cards, fallback to the latest completed scan, getting-started empty state; History filters, readable snapshot, formatted timestamps | P1-6, P1-8 | Implemented (D117) |
| Gate B | User review in a browser | | |
| PI-6 | Hygiene and docs: `.env.example` (`MAX_UPLOAD_BYTES` commented out; DASH/DASHBOARD naming), README, decisions | P1-9 | Implemented (D118) |
| PI-7 | P2 items the user selects (failure reason for FAILED scans, one shared HTTP client, weight cap in the UI, create-control UI, LICENSE, packaging, `make run`) | P2-1…P2-7 | Partly implemented (D119): shared client, create-control UI, `make run`. P2-1, P2-5 and P2-7 await the user |

Open decisions, left to the user: commit messages for each step; LICENSE (none until chosen). The navigation approach is settled in PI-2: keep the `page` session key, so existing screen tests stay valid.

### PI-1 record — §9 verdict (D113)

- **Defect:** in the Prompt 17 audit, a scan of `ambiguous.tf` under AWS-PRODUCTION (2 PASS, 8 INCONCLUSIVE) showed a green "No failed controls" badge and a green "No findings: no control failed" message with score 0. That contradicts §9.
- **Change:** `dashboard/views.py` gains `assessment_banner`, `assessment_label` and `no_findings_message`. `severity_badge_html` and `risk_gauge` take the INCONCLUSIVE count into account. `dashboard/app.py` shows the verdict on every risk panel (Dashboard, New Scan, Results), uses the new empty-findings message, and adds the History "Assessment" column. No backend file changed.
- **Tests:** in `tests/unit/test_dashboard_views.py`:
  - `test_assessment_banner_states`
  - `test_any_inconclusive_control_is_never_presented_as_clean`
  - `test_clean_scan_keeps_the_success_presentation`
  - `test_gauge_title_says_partial_when_any_control_is_inconclusive`
  - `test_assessment_label`

  In `tests/integration/test_dashboard_app.py`:
  - `test_dashboard_marks_an_inconclusive_scan_as_incomplete_not_clean`
  - `test_results_for_an_inconclusive_scan_do_not_say_clean`
  - `test_clean_and_failing_scans_get_their_own_verdicts`
  - `test_history_shows_a_verdict_per_scan`
- **Sensitivity check** (reverted): with the INCONCLUSIVE branches disabled, 10 tests failed.

### PI-2 record — design system and application shell (D114)

- **New files:**
  - `dashboard/theme.py`: tokens and a WCAG contrast function;
  - `dashboard/ui.py`: escaped HTML components, navigation, page copy and glossary;
  - `tests/unit/test_dashboard_ui.py`.
- **Changed:**
  - `dashboard/views.py`: colours come from the tokens, and the badge is drawn by `ui.severity_pill`;
  - `dashboard/app.py`: sidebar shell, page headers, workflow order, and "Control outcomes (one row per control)" replaces "(aggregate, §9)";
  - `.streamlit/config.toml`: a `[theme]` section was added, and the bind settings are unchanged.
- **Existing test touched:** `test_results_separate_aggregate_and_resource_level_with_reasons`. Its expected subheader text was updated to the new wording; the assertion is otherwise the same. No test was removed or relaxed.
- **New screen tests:**
  - `test_sidebar_has_workflow_navigation_api_status_and_glossary`
  - `test_every_screen_has_a_purpose_line_and_how_it_works`
  - `test_sidebar_reports_an_unreachable_api_without_failing_the_page`
  - `test_open_full_results_still_navigates_through_the_page_key`
- **Contrast of the replaced D108 colours** (text on badge): HIGH 2.46:1, PASS 3.03:1, LOW 3.45:1, CRITICAL 4.41:1. Every new pill pair is ≥ 4.5:1, which `test_every_pill_meets_aa_text_contrast` enforces.
- **Sensitivity checks** (reverted):
  - restoring the old HIGH badge colour failed 1 contrast test;
  - removing `escape()` from `ui.pill` failed 5 escaping tests.

### PI-3 record — New Scan and Results (D115)

- **Changed:**
  - `dashboard/app.py`: `page_new_scan` and `page_results` were rewritten. `render_risk_panel` gained `explain=`; on Results the explanation moves to its own tab.
  - `dashboard/views.py`: new helpers `evidence_markdown`, `md_escape`, `format_timestamp`, `format_bytes`, `upload_rules`, `policy_preview`, `filter_results`, `filter_findings`, `natural_key`, `score_breakdown_rows` and `score_formula_markdown`. The FAIL verdict wording is now "Each failing resource has a finding with its remediation."
  - `dashboard/api_client.py`: `get_settings`.
- **Existing tests:** all unchanged and passing. The tab order was chosen so that the existing index-based assertions (aggregate table first, resource table second) still hold.
- **New tests:** in `tests/unit/test_dashboard_views.py`, evidence labels and escaping, timestamp and size formatting, upload rules, policy preview, both filters, the score breakdown and the formula. Six screen tests in `tests/integration/test_dashboard_app.py`:
  - policy preview and upload rules;
  - result kept after another interaction, with no second scan;
  - Run blocked for a policy with no ACTIVE control;
  - tabs, with findings shown once, natural order and redacted evidence;
  - filters;
  - score-tab breakdown.
- **Sensitivity checks** (reverted):
  - not storing the New Scan result failed 2 tests;
  - ignoring the outcome filter failed 3 tests.
- **Next:** Gate A, where the user reviews New Scan and Results in a browser.

### PI-4 record — Controls and Policies (D116)

- **Changed:**
  - `dashboard/app.py`: `page_controls`, `_policy_form` and `page_policies` were rewritten, and `flash`/`show_flash` were added;
  - `dashboard/views.py`: new helpers `policy_key_problem`, `control_status_options`, `policy_status_options`, `control_label`, `policy_control_options`, `policy_rows`, `policies_using`, and the `MAX_RISK_WEIGHT` constant;
  - `dashboard/ui.py`: `PARAMETER_HINTS`, `POLICY_KEY_RULE` and the archive copy.
- **Existing test touched:** `test_controls_edit_and_archive_go_through_the_api` now clicks the new "Yes, archive it" confirmation after "Archive this control…". Its assertions are unchanged: the success message, then weight 3.0 and status ARCHIVED read back through the API. No test was removed or relaxed.
- **New unit tests:** key rule, status options, picker filtering, policy rows, and parameter hints checked against the schemas.
- **New screen tests:**
  - form status options;
  - archive confirmation and cancel;
  - archived control is read-only;
  - saved changes show immediately;
  - picker hides newly archived controls;
  - local key check makes no API call;
  - policy archive needs the confirmation box;
  - "Ready to scan" and the no-ACTIVE-control warning.
- **Sensitivity check** (reverted): offering ARCHIVED in the control form and showing archived controls in the picker failed 4 tests.

### PI-5 record — Dashboard and History (D117)

- **Changed:**
  - `dashboard/app.py`: `page_dashboard` and `page_history` were rewritten, and `go_to` was added;
  - `dashboard/views.py`: new helpers `latest_completed`, `findings_count`, `dashboard_kpis`, `scan_rows`, `filter_scans`, `snapshot_overview` and `snapshot_control_rows`;
  - `dashboard/ui.py`: `GETTING_STARTED`.
- **Existing tests:** all unchanged and passing.
- **New unit tests:** fallback selection, findings count, KPIs before and after scans, scan rows, the scan filter, snapshot overview and the snapshot comparison.
- **New screen tests:**
  - empty-state configuration KPIs and getting-started navigation;
  - newer FAILED scan reported, with fallback to the latest completed scan;
  - only-failed history;
  - recent scans with the "Open History" link;
  - History filters;
  - snapshot weights at scan time compared with now, after a weight edit;
  - FAILED scan detail.
- **Sensitivity checks** (reverted): with no fallback and no change detection, 5 tests failed.
- **Next:** Gate B, where the user reviews all six screens in a browser.

### PI-6 record — release hygiene and documentation (D118)

- **Changed:**
  - `Makefile`: `DASHBOARD_*` aliases;
  - `.env.example`: `MAX_UPLOAD_BYTES` commented out, grouped by reader;
  - `README.md`: configuration table, dashboard screens, `watchdog` note, decision range D1–D118.
- **New tests in `tests/unit/test_config.py`:**
  - `test_env_example_leaves_max_upload_bytes_commented_out`
  - `test_makefile_defaults_stay_on_localhost`
  - `test_makefile_accepts_the_env_example_dashboard_names_as_aliases`
  - `test_explicit_dash_variables_win_over_the_aliases`
  - `test_readme_documents_configuration_and_the_current_decision_log`

  The README test failed until D118 was recorded here, which shows that it detects drift.
- **Existing tests:** unchanged. `test_env_example_documents_required_variables` still finds `MAX_UPLOAD_BYTES=` (now in the commented example line). `test_dashboard_is_bound_to_loopback_and_reads_api_base_url` still finds `DASH_HOST   ?= 127.0.0.1`.
- **Not changed:** a local `.env` created from the old example keeps its uncommented `MAX_UPLOAD_BYTES` line. It is git-ignored user configuration, so it is left for the user.
- **Open:** LICENSE (user's choice), and the P2 items in PI-7.

### PI-7 record — optional items (D119)

- **Changed:**
  - `dashboard/api_client.py`: `shared_client` and `create_control`;
  - `dashboard/app.py`: create-control mode, and `main` uses the shared client;
  - `dashboard/ui.py`: `CONTROL_TEMPLATES` and `CONTROL_KEY_RULE`;
  - `dashboard/views.py`: `control_key_problem` and `parse_resource_types`;
  - `Makefile`: `run`;
  - `README.md`: `make run`, the create-control screen and the decision range.
- **Existing tests:** unchanged.
- **New tests:**
  - every template is accepted by `POST /api/controls`;
  - create through the dashboard, with the default weight;
  - the template follows the evaluator;
  - local key error, then the API's `INVALID_PARAMETERS`, with nothing created;
  - cancel;
  - shared client identity;
  - `make -n run` starts both servers on 127.0.0.1;
  - key rule and resource-type parsing.
- **Sensitivity checks** (reverted): removing the cache, and removing the local key check, each failed its test.

### Display fixes after the demo screenshots (D120)

- **Changed:**
  - `dashboard/views.py`: `coverage_metric` and `upload_limit_mb`;
  - `dashboard/app.py`: the coverage metric and caption, and the uploader's `max_upload_size`.
- **Existing tests:** one assertion in `test_dashboard_shows_latest_scan_gauge_badge_counts_coverage_and_explanation` now checks "Conclusive coverage 10 of 10" and the new caption, instead of the long sentence as the metric value. No test was removed or weakened.
- **New tests:** the coverage metric value on Results; the uploader limit is 1 MB with the API default; `coverage_metric` cases; `upload_limit_mb` rounding and invalid input.
- **Sensitivity checks** (reverted): restoring the long metric value, and dropping the uploader limit, each failed its test.
- **Screenshots** 02, 05, 09 and 10 were retaken after this fix: coverage reads "10 of 10" / "2 of 10" with its caption, and the upload box reads "1MB per file".
