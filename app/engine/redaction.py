"""Global redaction pass (REQUIREMENTS §8.4, §15). Applied by the runner to EVERY result's evidence and
explanation, on top of each evaluator's own allow-listed evidence builder (defence in depth).

* Keys whose name looks secret-bearing are fully masked.
* AWS access key IDs anywhere in a string keep their first four characters: ``AKIA****************``.
* Strings containing a private-key header are fully masked.
* The value of a secret-named assignment inside text (``password = "x"``, ``api_key: x``) is masked (D111).
* Only JSON literals survive (str/int/float/bool/None, lists, dicts); anything else → ``<non-literal>``.
* Strings are truncated to 128 characters (+ "…").
"""
from __future__ import annotations

import re
from typing import Any

MASK = "********"
NON_LITERAL = "<non-literal>"
MAX_STRING = 128

SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|private_?key|credential|key)")
AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b[\w.-]*(?:password|passwd|secret|token|api_?key|private_?key|credential|key)[\w.-]*)"
    r"(\s*[:=]\s*)(\"[^\"]*\"?|'[^']*'?|[^\s,;)]+)")


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


def mask_aws_key(value: str) -> str:
    return value[:4] + "*" * (len(value) - 4)


def scrub_text(text: str, limit: int = MAX_STRING) -> str:
    if PRIVATE_KEY.search(text):
        return MASK
    text = AWS_ACCESS_KEY.sub(lambda m: mask_aws_key(m.group(0)), text)
    text = SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", text)
    return text if len(text) <= limit else text[:limit] + "…"


def _scrub(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    if isinstance(value, dict):
        return {str(k): (MASK if is_secret_name(str(k)) and v is not None else _scrub(v)) for k, v in value.items()}
    return NON_LITERAL


def scrub_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """Return a scrubbed copy (input is not mutated)."""
    return _scrub(evidence)
