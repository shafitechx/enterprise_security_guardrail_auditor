"""Every Appendix A row is covered by at least one test (REQUIREMENTS §16.2), and the committed coverage report
docs/APPENDIX_A_COVERAGE.md is current."""
from __future__ import annotations

import re
from pathlib import Path

from tests.appendix_coverage import REPORT, ROOT, appendix_rows, coverage, render

EXPECTED_GROUPS = {"N": 22, "I": 15, "S": 10, "A": 14, "B": 23, "U": 12, "R": 6, "L": 13}


def test_appendix_a_rows_are_read_completely():
    ids = [r for r, _ in appendix_rows()]
    assert len(ids) == len(set(ids)) == sum(EXPECTED_GROUPS.values()) == 115
    for prefix, count in EXPECTED_GROUPS.items():
        assert [i for i in ids if i[0] == prefix] == [f"{prefix}{n}" for n in range(1, count + 1)]


def test_every_appendix_a_row_is_covered_by_a_test():
    uncovered = [row for row, tests in coverage().items() if not tests]
    assert uncovered == [], f"Appendix A rows without a test: {uncovered}"


def test_coverage_report_is_current():
    assert REPORT.read_text(encoding="utf-8") == render(), (
        "docs/APPENDIX_A_COVERAGE.md is stale: run .venv/bin/python -m tests.appendix_coverage")


def test_no_test_is_skipped_or_expected_to_fail():
    """Coverage only counts if the referenced tests really run (CLAUDE.md: never skip or weaken tests)."""
    pattern = re.compile(r"pytest\.(mark\.)?(skip|skipif|xfail)\b|pytest\.importorskip")
    offenders = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*.py")
                 if p.name != Path(__file__).name and pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
