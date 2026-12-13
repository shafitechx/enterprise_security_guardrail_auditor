"""GuardRail dashboard design tokens (product improvement step PI-2, D114). Pure data: no Streamlit, no backend.

One light theme. Every text/background pair used by a pill meets WCAG 2.x AA for normal text (≥ 4.5:1), and every
chart fill meets the non-text minimum (≥ 3:1) against the page background. ``tests/unit/test_dashboard_ui.py``
computes these ratios, so a token change that breaks contrast fails the suite. Colour never carries meaning alone:
every pill and chart mark also carries its text label.
"""
from __future__ import annotations

# ----------------------------------------------------------------------------- neutrals and brand
BACKGROUND = "#FFFFFF"
SURFACE = "#F8FAFC"          # cards, sidebar
BORDER = "#EAECF0"
TEXT = "#101828"             # body text 17.7:1 on white
TEXT_MUTED = "#475467"       # secondary text 7.7:1 on white
PRIMARY = "#1D4ED8"          # buttons, links, focus 6.7:1 on white
TRACK = BORDER               # gauge/axis track (decorative)

# ----------------------------------------------------------------------------- chart fills (≥ 3:1 on white)
OUTCOME_FILL = {"FAIL": "#B42318", "INCONCLUSIVE": "#DC6803", "PASS": "#067647", "NOT_APPLICABLE": "#667085"}
SEVERITY_FILL = {"CRITICAL": "#B42318", "HIGH": "#C4320A", "MEDIUM": "#B54708", "LOW": "#475467",
                 "None": "#067647"}
INCOMPLETE_FILL = OUTCOME_FILL["INCONCLUSIVE"]

# ----------------------------------------------------------------------------- pills: (background, text) ≥ 4.5:1
OUTCOME_PILL = {
    "FAIL": ("#FEE4E2", "#912018"),
    "INCONCLUSIVE": ("#FFFAEB", "#93370D"),
    "PASS": ("#DCFAE6", "#085D3A"),
    "NOT_APPLICABLE": ("#F2F4F7", "#344054"),
}
SEVERITY_PILL = {
    "CRITICAL": ("#B42318", "#FFFFFF"),
    "HIGH": ("#C4320A", "#FFFFFF"),
    "MEDIUM": ("#FEF0C7", "#7A2E0E"),
    "LOW": ("#475467", "#FFFFFF"),
    "None": ("#067647", "#FFFFFF"),
}
INCOMPLETE_PILL = OUTCOME_PILL["INCONCLUSIVE"]
NEUTRAL_PILL = OUTCOME_PILL["NOT_APPLICABLE"]
STATUS_PILL = {  # control / policy / scan lifecycle states
    "ACTIVE": OUTCOME_PILL["PASS"], "COMPLETED": OUTCOME_PILL["PASS"],
    "INACTIVE": NEUTRAL_PILL, "ARCHIVED": NEUTRAL_PILL,
    "FAILED": OUTCOME_PILL["FAIL"],
}

# ----------------------------------------------------------------------------- type and spacing
FONT_STACK = ('-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif')
SPACE = {"xs": 4, "sm": 8, "md": 16, "lg": 24, "xl": 32}  # px, 4/8 grid
RADIUS = 8                                                  # px, cards and pills


def _luminance(hex_color: str) -> float:
    value = hex_color.lstrip("#")
    channels = [int(value[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(a: str, b: str) -> float:
    """WCAG 2.x contrast ratio between two #RRGGBB colours (1.0–21.0)."""
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)
