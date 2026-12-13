"""Logging policy: sensitive in-flight values never reach log output (defence-in-depth layer)."""
from __future__ import annotations

import logging

import pytest

from app.core.logging import REDACTED_RECORD_MESSAGE, SensitiveDataFilter, configure_logging, sensitive_values

FAKE_SECRET = "hunter2-fake-password"
FAKE_SOURCE = 'resource "aws_db_instance" "db" {\n  password = "hunter2-fake-password"\n}\n'


@pytest.fixture
def filtered_caplog(caplog):
    caplog.handler.addFilter(SensitiveDataFilter())
    caplog.set_level(logging.DEBUG)
    return caplog


def _all_log_text(caplog) -> str:
    return "\n".join(caplog.handler.format(r) for r in caplog.records)


def test_record_with_registered_secret_in_message_is_suppressed(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values([FAKE_SECRET]):
        log.warning("value was %s", FAKE_SECRET)
    assert FAKE_SECRET not in _all_log_text(filtered_caplog)
    assert filtered_caplog.records[-1].getMessage() == REDACTED_RECORD_MESSAGE


def test_record_with_secret_in_exception_is_suppressed_and_exc_info_dropped(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values([FAKE_SECRET]):
        try:
            raise ValueError(f"bad value {FAKE_SECRET}")
        except ValueError:
            log.exception("failure while scanning")
    text = _all_log_text(filtered_caplog)
    assert FAKE_SECRET not in text
    assert filtered_caplog.records[-1].exc_info is None


def test_any_source_line_is_suppressed_when_source_registered(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values([FAKE_SOURCE]):
        log.info("debug line: %s", 'resource "aws_db_instance" "db" {')
    assert 'aws_db_instance" "db"' not in _all_log_text(filtered_caplog)


def test_unrelated_records_pass_unchanged(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values([FAKE_SECRET]):
        log.info("scan %s completed with %d results", 42, 7)
    assert filtered_caplog.records[-1].getMessage() == "scan 42 completed with 7 results"


def test_registration_is_scoped_to_the_block(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values([FAKE_SECRET]):
        pass
    log.info("after block: %s", "harmless")
    assert filtered_caplog.records[-1].getMessage() == "after block: harmless"


def test_very_short_values_are_not_registered(filtered_caplog):
    log = logging.getLogger("guardrail.test")
    with sensitive_values(["ab", ""]):
        log.info("tab and abc")
    assert filtered_caplog.records[-1].getMessage() == "tab and abc"


def test_configure_logging_installs_filter_on_root_handlers():
    configure_logging("INFO")
    configure_logging("INFO")  # idempotent
    root = logging.getLogger()
    assert root.handlers
    for h in root.handlers:
        if type(h).__name__ == "LogCaptureHandler":
            continue  # pytest's own capture handlers are added outside our configuration
        assert sum(isinstance(f, SensitiveDataFilter) for f in h.filters) == 1
