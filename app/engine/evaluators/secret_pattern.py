"""secret_pattern (REQUIREMENTS §8.4; design ARCHITECTURE §4.4).

File-scoped (``resource_types = ["*"]``): scans the full in-memory source text line by line, INCLUDING comments.
Only the named, built-in pattern sets below exist; user-supplied regex is rejected by the parameter schema.
Every pattern is linear-time (no nested quantifiers) and compiled at import.

* ``aws_access_key``               ``AKIA``/``ASIA`` + 16 upper-case alphanumerics, on word boundaries.
                                   Masked to the first four characters: ``AKIA****************``.
* ``generic_password_assignment``  a quoted string literal assigned (``=`` or ``:``, name optionally quoted,
                                   D71) to a name ending in password/passwd/secret/token/api_key/apikey
                                   (case-insensitive). The literal must be non-empty and must not contain
                                   ``${`` (S4, D72). Unquoted references never match (S3). Masked ``********``.
* ``private_key_block``            a ``-----BEGIN … PRIVATE KEY-----`` header (one result per block, at the
                                   header line). Masked ``********``.

Each match → FAIL at ``<sanitised-filename>:<line>`` (several matches on one line → separate results, S8).
No match → one file-level PASS at ``<sanitised-filename>`` with the §8.4 caveat.
Evidence: ``{pattern_set, line, masked_value}``. Matched text and source lines are never returned.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from app.engine.normalizer import Resource
from app.engine.redaction import MASK, mask_aws_key
from app.engine.results import Evaluation, ScanContext
from app.schemas.evaluator_params import SecretPatternParams

CAVEAT = "No configured pattern matched. This is not proof that the file contains no secrets."

_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ASSIGNMENT = re.compile(
    r"""(?<![A-Za-z0-9_])"?(?:[A-Za-z0-9_]*_)?(?:password|passwd|secret|token|api_key|apikey)"?"""
    r"""\s*[=:]\s*"((?:[^"\\]|\\.)*)\"""",
    re.IGNORECASE,
)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")


def _aws(line: str) -> Iterator[tuple[int, str]]:
    for m in _AWS_KEY.finditer(line):
        yield m.start(), mask_aws_key(m.group(0))


def _assignment(line: str) -> Iterator[tuple[int, str]]:
    for m in _ASSIGNMENT.finditer(line):
        value = m.group(1)
        if value and "${" not in value:
            yield m.start(), MASK


def _private_key(line: str) -> Iterator[tuple[int, str]]:
    for m in _PRIVATE_KEY.finditer(line):
        yield m.start(), MASK


PATTERN_SETS: dict[str, Callable[[str], Iterator[tuple[int, str]]]] = {
    "aws_access_key": _aws,
    "generic_password_assignment": _assignment,
    "private_key_block": _private_key,
}


def _lines(source: str) -> Iterator[tuple[int, str]]:
    """1-based lines split on LF only (CR stripped), so numbering matches the parser's (D74)."""
    for number, line in enumerate(source.split("\n"), start=1):
        yield number, line.rstrip("\r")


def evaluate(params: SecretPatternParams, resources: list[Resource], ctx: ScanContext) -> list[Evaluation]:
    filename = ctx.filename
    matches: list[tuple[int, int, str, str]] = []  # (line, column, pattern_set, masked_value)
    for number, line in _lines(ctx.source):
        for name in params.pattern_sets:
            matches.extend((number, column, name, masked) for column, masked in PATTERN_SETS[name](line))
    if not matches:
        return [Evaluation(filename, "PASS", {}, CAVEAT, None)]
    matches.sort(key=lambda m: (m[0], m[1]))
    return [
        Evaluation(f"{filename}:{number}", "FAIL",
                   {"pattern_set": name, "line": number, "masked_value": masked},
                   f"pattern set {name} matched at line {number}; the value is redacted", number)
        for number, _column, name, masked in matches
    ]
