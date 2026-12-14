"""Design system (product improvement step PI-2, D114): accessible tokens, escaped components, page copy.

Pure tests: no Streamlit runtime, no server.
"""
from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

import pytest

from dashboard import theme, ui, views

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = REPO_ROOT / "dashboard"
AA_TEXT, AA_NON_TEXT = 4.5, 3.0
HOSTILE = '<script>alert("x")</script>&"\''

# ----------------------------------------------------------------------------- contrast (WCAG 2.x)


def test_contrast_ratio_matches_the_wcag_reference_points():
    assert theme.contrast_ratio("#000000", "#FFFFFF") == pytest.approx(21.0)
    assert theme.contrast_ratio("#777777", "#777777") == pytest.approx(1.0)
    assert theme.contrast_ratio("#767676", "#FFFFFF") == pytest.approx(4.54, abs=0.01)  # classic AA threshold grey


@pytest.mark.parametrize(("name", "pair"), [
    *[(f"outcome {k}", v) for k, v in theme.OUTCOME_PILL.items()],
    *[(f"severity {k}", v) for k, v in theme.SEVERITY_PILL.items()],
    *[(f"status {k}", v) for k, v in theme.STATUS_PILL.items()],
    ("incomplete", theme.INCOMPLETE_PILL),
])
def test_every_pill_meets_aa_text_contrast(name, pair):
    background, foreground = pair
    assert theme.contrast_ratio(background, foreground) >= AA_TEXT, name


@pytest.mark.parametrize("surface", [theme.BACKGROUND, theme.SURFACE])
@pytest.mark.parametrize("color", [theme.TEXT, theme.TEXT_MUTED, theme.PRIMARY])
def test_text_and_primary_colours_meet_aa_on_every_surface(color, surface):
    assert theme.contrast_ratio(color, surface) >= AA_TEXT


@pytest.mark.parametrize("surface", [theme.BACKGROUND, theme.SURFACE])
@pytest.mark.parametrize("fill", sorted({*theme.OUTCOME_FILL.values(), *theme.SEVERITY_FILL.values()}))
def test_every_chart_fill_meets_the_non_text_minimum(fill, surface):
    assert theme.contrast_ratio(fill, surface) >= AA_NON_TEXT


def test_charts_use_the_theme_tokens():
    assert views.OUTCOME_COLORS == theme.OUTCOME_FILL and views.SEVERITY_COLORS == theme.SEVERITY_FILL
    assert views.TEXT_COLOR == theme.TEXT and views.INCOMPLETE_COLOR == theme.INCOMPLETE_FILL


def test_streamlit_theme_matches_the_tokens_and_keeps_the_loopback_binding():
    config = tomllib.loads((REPO_ROOT / ".streamlit" / "config.toml").read_text())
    assert config["server"]["address"] == "127.0.0.1"
    assert config["client"]["toolbarMode"] == "minimal"  # no Deploy button in the local demo
    t = config["theme"]
    assert t["base"] == "light"
    assert (t["primaryColor"], t["backgroundColor"], t["secondaryBackgroundColor"], t["textColor"], t["borderColor"]) \
        == (theme.PRIMARY, theme.BACKGROUND, theme.SURFACE, theme.TEXT, theme.BORDER)


def _string_constants(path: Path) -> list[str]:
    """String literals in a module, excluding docstrings."""
    tree = ast.parse(path.read_text())
    docstrings = {id(n.body[0].value) for n in ast.walk(tree)
                  if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body
                  and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]


@pytest.mark.parametrize("module", ["app.py", "views.py", "ui.py"])
def test_colours_come_only_from_the_theme_module(module):
    hard_coded = [s for s in _string_constants(DASHBOARD / module) if re.search(r"#[0-9A-Fa-f]{6}\b", s)]
    assert hard_coded == [], hard_coded


# ----------------------------------------------------------------------------- escaped components


@pytest.mark.parametrize("html", [
    ui.pill(HOSTILE, theme.NEUTRAL_PILL, title=HOSTILE),
    ui.outcome_pill(HOSTILE),
    ui.status_pill(HOSTILE),
    ui.severity_pill(HOSTILE),
    ui.kpi_card(HOSTILE, HOSTILE, HOSTILE),
    ui.api_status_html({"status": "ok", "version": HOSTILE}),
])
def test_components_escape_every_dynamic_value(html):
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'alert("x")' not in html  # quotes are escaped too


@pytest.mark.parametrize(("severity", "label", "pair"), [
    ("CRITICAL", "Highest failed severity: CRITICAL", theme.SEVERITY_PILL["CRITICAL"]),
    ("HIGH", "Highest failed severity: HIGH", theme.SEVERITY_PILL["HIGH"]),
    ("MEDIUM", "Highest failed severity: MEDIUM", theme.SEVERITY_PILL["MEDIUM"]),
    ("LOW", "Highest failed severity: LOW", theme.SEVERITY_PILL["LOW"]),
    ("None", "No failed controls", theme.SEVERITY_PILL["None"]),
])
def test_severity_pill_names_the_severity_in_text_and_uses_its_token(severity, label, pair):
    html = ui.severity_pill(severity)
    assert label in html and f"background:{pair[0]};color:{pair[1]}" in html
    assert views.severity_badge_html(severity) == html


def test_outcome_pill_uses_readable_labels():
    assert ">NOT APPLICABLE<" in ui.outcome_pill("NOT_APPLICABLE") and ">FAIL<" in ui.outcome_pill("FAIL")


def test_api_status_reports_connected_or_unreachable():
    assert "API connected · v1.0.0" in ui.api_status_html({"status": "ok", "version": "1.0.0"})
    assert "API unreachable" in ui.api_status_html(None)
    assert "API unreachable" in ui.api_status_html({"status": "degraded"})


# ----------------------------------------------------------------------------- navigation and copy


def test_navigation_lists_the_six_screens_in_workflow_order():
    assert ui.PAGES == ("Dashboard", "New Scan", "Results", "History", "Controls", "Policies")
    assert len(ui.NAV_CAPTIONS) == len(ui.PAGES)
    assert all(ui.nav_label(p).endswith(p) and ui.nav_label(p).startswith(":material/") for p in ui.PAGES)


def test_every_screen_has_a_purpose_and_how_it_works():
    assert set(ui.PAGE_INFO) == set(ui.PAGES)
    for page, (purpose, how) in ui.PAGE_INFO.items():
        assert purpose.endswith(".") and len(purpose) <= 220, page
        assert how.strip(), page


def test_glossary_defines_all_four_outcomes_and_the_score():
    for term in ("**PASS**", "**FAIL**", "**INCONCLUSIVE**", "**NOT APPLICABLE**", "**Risk score**"):
        assert term in ui.GLOSSARY
    assert "never treated as a pass" in ui.GLOSSARY


@pytest.mark.parametrize("module", ["app.py", "views.py", "ui.py"])
def test_no_requirement_section_references_in_user_facing_text(module):
    shown = [s for s in _string_constants(DASHBOARD / module) if "§" in s]
    assert shown == [], shown
