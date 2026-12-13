# Phase 0 parser spike: recorded results

Throwaway investigation for REQUIREMENTS §7.2. **This is not application code.** Everything below was observed by running the scripts in this folder. The raw outputs are in `results/*.json`.

- **Run on:** 2026-12-13, starting 18:28Z (after Prompt 3); timebox 30 min, finished 18:32Z
- **Environment:** macOS (Darwin 22.6.0), CPython **3.12.16** in `.venv`
- **Pinned for the spike:** `python-hcl2==8.2.0` (latest on PyPI at spike time), `lark==1.3.1`, `fastapi==0.168.0`, `starlette==1.10.0`, `python-multipart==0.0.34`, `uvicorn==0.56.0`, `httpx==0.29.0`, `pydantic==2.14.4`

| Script | Purpose | Output |
|---|---|---|
| `parser_spike.py` | Items 1–9, literal types, syntax error; default and `with_meta=True` options; jsonencode re-parse probe | `results/NN_*.json`, `results/05_jsonencode_reparse_probe.json`, `results/_versions.json` |
| `meta_and_strings_spike.py` | Item 10 (line metadata), heredoc option, string unescaping, parse-exception attributes | `results/meta_and_strings.json` |
| `upload_limit_spike.py` | Item 11: multipart buffering vs size limit, over real HTTP against uvicorn | `results/upload_limit.json` |

Inputs live in `inputs/`. Fake secrets only.

Reproduce:

```bash
.venv/bin/python spikes/parser_spike.py
.venv/bin/python spikes/meta_and_strings_spike.py
.venv/bin/python spikes/upload_limit_spike.py
```

## General output shape (python-hcl2 8.2.0, default `SerializationOptions`)

Defaults observed: `with_comments=True`, `with_meta=False`, `explicit_blocks=True`, `preserve_heredocs=True`, `strip_string_quotes=False`, `wrap_objects=False`, `wrap_tuples=False`.

```json
{"resource": [{"\"aws_security_group\"": {"\"web\"": {"name": "\"web\"", "ingress": [{..., "__is_block__": true}], "__is_block__": true}}}]}
```

- `resource` is a list with **one single-key dict per resource block**. The type and name keys **keep their double quotes** (`"\"aws_s3_bucket\""`).
- **Two resource blocks with the same address are both returned.** The parser does not reject duplicates, although Terraform would.
- `variable`, `provider`, `locals`, `data` and `module` come back as separate top-level keys.
- Blocks carry `"__is_block__": true`. The attribute form `ingress = []` gives a plain list with no marker.
- `__comments__` keys appear inside bodies and at top level (`with_comments=True`). The normaliser must drop them.
- A comment-only file gives `{"__comments__": [...]}`; a whitespace-only file gives `{}`. Neither raises.

## Item-by-item results

| # | Item | Observed output | Normaliser rule derived |
|---|---|---|---|
| 1 | Nested `ingress` blocks | Repeated blocks become a list of dicts, each with `__is_block__: true`. `egress` is kept separately | A block is a list of dicts; strip `__is_block__` |
| 2 | List attribute | `["\"10.0.0.0/8\"", "\"0.0.0.0/0\"", "${var.extra_cidr}"]`, a native list with mixed elements | Each element is normalised on its own: literal or `Unresolved` |
| 3 | `var.*` reference | `"${var.public}"`, with no surrounding quotes. `local.*`, `data.*` and `module.*` look the same | An **unquoted** string `${...}` is an expression → `Unresolved` |
| 3b | Interpolated string | `"\"${var.db_password}\""`, `"\"prefix-${var.env}\""`, quoted but containing `${` | A quoted string whose content contains `${` → `Unresolved("interpolation")` |
| 4 | Resource reference | `"${aws_s3_bucket.x.id}"`, `"${aws_s3_bucket.x.bucket}"` | `Unresolved` keeps a structured `ref` = `("aws_s3_bucket","x","id")` for exact-pattern references only, used by S3 companion matching |
| 5 | `jsonencode({...})` | The whole call is one expression string: `"${jsonencode({Version = \"2012-10-17\", Statement = [...]})}"`. Colon syntax is rewritten to `=` | See jsonencode below |
| 6 | Heredoc | Default: `"\"<<EOT\n{...}\nEOT\""` (markers kept). With `preserve_heredocs=False`: a normal escaped quoted string, and `<<-` indentation is trimmed. `${var.bucket}` inside stays literal text | Parse with `preserve_heredocs=False`; then a heredoc is just a quoted string (rule 3b applies) |
| 7 | `dynamic "ingress"` | `"dynamic": [{"\"ingress\"": {"for_each": "${var.rules}", "content": [{...}]}}]` | A `dynamic` key → `DynamicBlock(name)` marker → INCONCLUSIVE for evaluators that read that block |
| 8 | `count` | `count = 0` → `0` (int); `count = 1` → `1` (int); conditional → `"${var.create ? 1 : 0}"`; `count = "1"` → `"\"1\""` (quoted string) | Native int 0 → exclude; native int ≥ 1 → evaluate; anything else, **including the quoted `"1"`**, → existence unknown → INCONCLUSIVE (conservative) |
| 9 | `for_each` | `"${toset([\"a\", \"b\"])}"`, `"${var.dbs}"`, or a native dict `{"a":1,"b":2}` for a literal map | Any `for_each` key → INCONCLUSIVE (§7.3) |
| 10 | Line metadata / `with_meta` | **`SerializationOptions(with_meta=True)` exists but emits no `__start_line__`/`__end_line__` in 8.2.0.** The field is declared and the transformer never implements it (`grep` over the package). **However**, `hcl2.parses_to_tree(src)` returns a lark `Tree` whose `block` nodes have correct `meta.line` and `meta.end_line` (verified: `aws_ebs_volume.first` line 3, `.second` line 7) | Line numbers come from a second pass over `parses_to_tree`, mapping the top-level `resource` block labels (type, name) to `meta.line`. With duplicate addresses or any mismatch → `line = None` |
| 11 | Multipart and size limit | See below | Buffered, per-part-measuring ASGI middleware |

### Literal types (`12_literal_types.tf`)

| HCL | Parser output | Normalised |
|---|---|---|
| `true` / `false` | `True` / `False` | bool |
| `"true"` | `"\"true\""` | **str `"true"`** (not bool; see Decision D14 in ARCHITECTURE.md) |
| `22`, `-1`, `1.5` | `22`, `-1`, `1.5` | int/float |
| `"22"`, `"-1"` | `"\"22\""`, `"\"-1\""` | str |
| `protocol = 6` | `6` | int (the network evaluator compares as a string: `"6"`) |
| `null` | `None` | `Unresolved("null")`. The attribute is declared but carries no value, so the outcome is INCONCLUSIVE, not "missing" |
| `""` | `"\"\""` | str `""` |
| `"a\"b"` | `"\"a\\\"b\""` | escape sequences stay raw → unescape with `hcl2.utils.process_escape_sequences` → `a"b` |
| `{ k = "v" }` | native dict with quoted string values | recursive normalisation |

`process_escape_sequences` handles `\"`, `\n`, `\\` and `\uXXXX`. It leaves `$${` and `%%{` untouched, so a literal `$${` is seen as containing `${` and becomes `Unresolved`. That errs toward INCONCLUSIVE.

### jsonencode (item 5): proven forms

The expression string is `${jsonencode(<inner>)}`. Re-parsing `hcl2.loads("tmp = " + inner)` gave:

| Form | Re-parse result | Support |
|---|---|---|
| Object with `Statement = [ {..} ]`, scalar `Action`/`Resource` | dict with quoted string leaves | **Supported** |
| List `Action = ["s3:GetObject","*"]`, `Resource = ["*"]` | lists of quoted strings | **Supported** |
| `Statement = { ... }` (single object) | dict | **Supported** |
| Quoted keys with colon syntax `"Version" : ...` | keys keep quotes (`"\"Version\""`) → strip | **Supported** |
| `Resource = var.arn` inside | `"${var.arn}"` | That value is `Unresolved` → INCONCLUSIVE |
| `Statement = [for a in var.actions : {...}]` | the whole `Statement` is `"${[for ...]}"` | `Unresolved` → INCONCLUSIVE |

Rule: only when the attribute value is exactly `${jsonencode(` … `)}` **and** the re-parse succeeds **and** gives a dict is the result treated as a literal policy document, which is then normalised recursively. Any other shape, such as `jsonencode(...)` nested inside `merge()`, a re-parse error or a non-dict result, gives INCONCLUSIVE.

### Literal JSON string policy

`policy = "{\"Version\":...}"` comes back as `"\"{\\\"Version\\\":...}\""`. Stripping the outer quotes, running `process_escape_sequences` and then `json.loads` gives the policy dict (verified).

### Syntax errors (`13_syntax_error.tf`)

`hcl2.loads` raises `lark.exceptions.UnexpectedToken` (MRO: `ParseError → UnexpectedInput → LarkError → Exception`) with `.line = 3` and `.column = 25`. **`str(exc)` contains source text** (`Token('STRING_CHARS', '= true\n\n')`). Rule: catch `Exception` from the parser and return only the fixed message `"HCL syntax error at line {line}, column {column}"` (or `"HCL syntax error"` without a position). Never use `str(exc)`, never log it, and raise with `from None` so the traceback chain is dropped.

## Item 11: multipart buffering and the size limit (`results/upload_limit.json`)

A real uvicorn server on 127.0.0.1 received real HTTP multipart uploads. `MultiPartParser.parse` was wrapped to record when Starlette begins form parsing.

| Scenario | File size | Client sees | Starlette parser started | Handler ran |
|---|---|---|---|---|
| 1. No middleware | 1 MiB + 1 | **200** | yes | yes (with the whole 1,048,577 bytes) |
| 2. v1 pass-through stream counter, Content-Length | 1 MiB + 1 | **200** | yes | yes |
| 3. v1 stream counter, chunked | 1 MiB + 1 | **200** | yes | yes |
| 4. v1, small | 1 KiB | 200 | yes | yes |
| 5. v1, lying Content-Length (100) | 1 MiB + 1 | client BrokenPipe | yes | no |
| 6. **v2 buffered + per-part**, Content-Length | 1 MiB + 1 | **422 FILE_TOO_LARGE** | **no** | **no** |
| 7. **v2**, chunked (no Content-Length) | 1 MiB + 1 | **422 FILE_TOO_LARGE** | **no** | **no** |
| 8. **v2**, exactly the limit | 1 MiB | 200 | yes | yes |
| 9. **v2**, small | 1 KiB | 200 | yes | yes |
| 10. **v2**, 5 MiB chunked | 5 MiB | **422** (body-total cap) | **no** | **no** |
| 11. v2, lying Content-Length | 1 MiB + 1 | client BrokenPipe | yes (100 bytes only) | no |

**Findings**

1. Without middleware, FastAPI/Starlette parses and spools the **whole** multipart body before the handler runs. Scenario 1 confirms §12: checking in the handler is too late.
2. A **pass-through** counter (v1) cannot meet U8. The multipart framing for a 1 MiB + 1 byte file adds 262 bytes (body = 1,048,839), which is under `limit + 16 KiB allowance`. Starlette's parser also starts on the **first** chunk, so a pass-through design can never reject "before multipart parsing".
3. **Design v2 works.** The middleware buffers the raw body (bounded by `limit + 16 KiB`) **before** the app runs. It feeds each chunk to python-multipart's streaming `MultipartParser` to measure each part's payload, and rejects once any part exceeds `limit` or the body exceeds `limit + allowance`. Otherwise it replays the buffered body to the app. A rejected request never reaches Starlette's form parser or the handler (scenarios 6, 7 and 10). The boundary is exact: a 1,048,576-byte file is accepted and 1,048,577 is rejected. Peak memory per request is about 1.06 MiB.
4. A **lying Content-Length** is safe. uvicorn (h11) only delivers the declared number of bytes, so the app sees a truncated body and the handler never runs. The app returns its own validation error in the standard shape.
5. Content-Length is only an optimisation for early rejection; it is never relied on (scenario 7 has none).

## Observed limitations of python-hcl2 8.2.0

- `with_meta` is a no-op. Line numbers need the extra `parses_to_tree` pass, so the source is parsed twice, which is acceptable for files under 1 MiB.
- Duplicate resource addresses are not rejected.
- Expressions arrive as reconstructed text (`${...}`), not as an AST. Reference detection must use an anchored, exact pattern; anything that doesn't match is `Unresolved`.
- `$${` and `%%{` escapes are not unescaped by `process_escape_sequences`, which errs toward INCONCLUSIVE.
- Exception messages include source fragments and must never be surfaced.
