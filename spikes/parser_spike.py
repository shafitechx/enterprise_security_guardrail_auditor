"""Phase 0 parser spike (REQUIREMENTS §7.2 items 1-10 plus literal types and syntax errors).

Throwaway investigation script. It is not application code.
Run: .venv/bin/python spikes/parser_spike.py
Writes the raw parser output for every input to spikes/results/<name>.json.
"""
from __future__ import annotations

import json
import sys
import traceback
from importlib.metadata import version
from pathlib import Path

import hcl2
from hcl2 import SerializationOptions

HERE = Path(__file__).parent
INPUTS = HERE / "inputs"
RESULTS = HERE / "results"
RESULTS.mkdir(exist_ok=True)

DEFAULT = SerializationOptions()
WITH_META = SerializationOptions(with_meta=True)


def dump(obj) -> str:
    return json.dumps(obj, indent=2, default=repr, ensure_ascii=False)


def run_file(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    out: dict = {"input": path.name}
    for label, opts in (("default", DEFAULT), ("with_meta", WITH_META)):
        try:
            out[label] = hcl2.loads(text, serialization_options=opts)
        except Exception as exc:  # noqa: BLE001 - spike: record any exception verbatim
            out[label] = {
                "__exception_type__": f"{type(exc).__module__}.{type(exc).__name__}",
                "__exception_str__": str(exc),
                "__mro__": [c.__name__ for c in type(exc).__mro__],
            }
    return out


def jsonencode_reparse_probe() -> dict:
    """Item 5: check whether the jsonencode inner object can be re-parsed or is already a dict."""
    text = (INPUTS / "05_jsonencode.tf").read_text(encoding="utf-8")
    parsed = hcl2.loads(text)
    probes = {}
    for res in parsed.get("resource", []):
        for rtype, named in res.items():
            for name, body in named.items():
                pol = body.get("policy")
                entry = {"python_type": type(pol).__name__, "value": pol}
                if isinstance(pol, str) and pol.startswith("${jsonencode(") and pol.endswith(")}"):
                    inner = pol[len("${jsonencode("):-2]
                    try:
                        entry["reparse_tmp"] = hcl2.loads("tmp = " + inner)
                    except Exception as exc:  # noqa: BLE001
                        entry["reparse_tmp"] = {"__exception_type__": type(exc).__name__,
                                                "__exception_str__": str(exc)[:300]}
                probes[f"{rtype}.{name}"] = entry
    return probes


def main() -> int:
    meta = {
        "python": sys.version,
        "python-hcl2": version("python-hcl2"),
        "lark": version("lark"),
        "serialization_defaults": {k: getattr(DEFAULT, k) for k in DEFAULT.__dataclass_fields__},
    }
    (RESULTS / "_versions.json").write_text(dump(meta))
    print(dump(meta))
    for path in sorted(INPUTS.glob("*.tf")):
        res = run_file(path)
        (RESULTS / f"{path.stem}.json").write_text(dump(res))
        print(f"== {path.name}: default={'exception' if '__exception_type__' in res['default'] else 'ok'}")
    try:
        probe = jsonencode_reparse_probe()
    except Exception:  # noqa: BLE001
        probe = {"__traceback__": traceback.format_exc()}
    (RESULTS / "05_jsonencode_reparse_probe.json").write_text(dump(probe))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
