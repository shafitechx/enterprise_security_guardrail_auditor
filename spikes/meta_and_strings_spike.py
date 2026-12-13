"""Phase 0 spike, item 10 plus string handling. Throwaway; not application code.

Probes:
  A. Does SerializationOptions(with_meta=True) emit __start_line__? (observed separately in parser_spike.py)
  B. Can top-level resource block start lines be recovered from hcl2.parses_to_tree() (lark meta)?
  C. Heredoc output with preserve_heredocs=False.
  D. Unescaping a quoted HCL string literal (literal JSON policy) via hcl2.utils.process_escape_sequences.
  E. Sanitisation inputs: the attributes available on a lark parse exception.
Run: .venv/bin/python spikes/meta_and_strings_spike.py
"""
from __future__ import annotations

import json
from pathlib import Path

import hcl2
from hcl2 import SerializationOptions
from hcl2.utils import process_escape_sequences

HERE = Path(__file__).parent
INPUTS = HERE / "inputs"
RESULTS = HERE / "results"


def token_text(tree) -> str:
    return "".join(str(tok) for tok in tree.scan_values(lambda v: True))


def resource_lines(src: str) -> list[dict]:
    tree = hcl2.parses_to_tree(src)
    out = []
    for t in tree.iter_subtrees_topdown():
        if t.data != "block":
            continue
        ident, *labels = [c for c in t.children if hasattr(c, "data") and c.data in ("identifier", "string")][:3]
        kind = token_text(ident)
        label_text = [token_text(l).strip('"') for l in labels]
        out.append({"keyword": kind, "labels": label_text,
                    "line": t.meta.line, "end_line": t.meta.end_line})
    return out


def main() -> None:
    res: dict = {}
    # B: line metadata from the lark tree (nested blocks are included too; the app keeps only top-level resources)
    for name in ("10_meta.tf", "01_nested_ingress.tf", "04_resource_reference.tf"):
        res[f"B_lines::{name}"] = resource_lines((INPUTS / name).read_text())
    # C: heredocs with preserve_heredocs=False
    res["C_heredoc_preserve_false"] = hcl2.loads(
        (INPUTS / "06_heredoc.tf").read_text(),
        serialization_options=SerializationOptions(preserve_heredocs=False))
    # D: unescape a quoted literal JSON string
    parsed = hcl2.loads((INPUTS / "05_jsonencode.tf").read_text())
    raw = None
    for r in parsed["resource"]:
        for _t, named in r.items():
            if '"json_string"' in named:
                raw = named['"json_string"']["policy"]
    inner = raw[1:-1]
    unescaped = process_escape_sequences(inner)
    res["D_json_string"] = {"raw": raw, "unescaped": unescaped, "json_loads": json.loads(unescaped)}
    res["D_escape_examples"] = {s: process_escape_sequences(s) for s in
                                ['a\\"b', "line\\nbreak", "$${not_interp}", "%%{not_directive}", "\\u0041"]}
    # E: parse exception attributes
    try:
        hcl2.loads((INPUTS / "13_syntax_error.tf").read_text())
    except Exception as exc:  # noqa: BLE001
        res["E_exception"] = {
            "type": type(exc).__name__,
            "line": getattr(exc, "line", None),
            "column": getattr(exc, "column", None),
            "str_contains_source_fragment": "= true" in str(exc),
        }
    (RESULTS / "meta_and_strings.json").write_text(json.dumps(res, indent=2, default=repr, ensure_ascii=False))
    print(json.dumps(res, indent=1, default=repr, ensure_ascii=False))


if __name__ == "__main__":
    main()
