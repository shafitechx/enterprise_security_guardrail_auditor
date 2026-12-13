"""Logging policy: never log uploaded source, parser fragments or secret values.

Layer 1 (primary): application code logs only metadata — codes, counts, ids, hashes, sanitised filenames.
           It never passes source text, raw_block, attribute values or exception messages from the parser.
Layer 2 (defence in depth): ``SensitiveDataFilter`` is attached to the root handlers. Code that holds
           sensitive in-flight data (e.g. the scan pipeline) registers it with ``sensitive_values(...)``;
           any log record whose rendered message, args or exception text contains a registered value is
           replaced with a fixed placeholder and its exc_info dropped.
"""
from __future__ import annotations

import contextvars
import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager

REDACTED_RECORD_MESSAGE = "[log record suppressed: contained sensitive scan data]"
_MIN_LEN = 4  # very short values would cause false suppression of unrelated records

_sensitive: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar("guardrail_sensitive", default=())


@contextmanager
def sensitive_values(values: Iterable[str]) -> Iterator[None]:
    """Register values that must never appear in logs for the duration of the block (context-local)."""
    extra = tuple(v for v in values if isinstance(v, str) and len(v) >= _MIN_LEN)
    token = _sensitive.set(_sensitive.get() + extra)
    try:
        yield
    finally:
        _sensitive.reset(token)


def _contains_sensitive(text: str, values: tuple[str, ...]) -> bool:
    if not text:
        return False
    for v in values:
        if v in text:
            return True
        # Large values (e.g. the whole source): also catch any of its non-trivial lines.
        if "\n" in v:
            for line in v.splitlines():
                line = line.strip()
                if len(line) >= 8 and line in text:
                    return True
    return False


class SensitiveDataFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        values = _sensitive.get()
        if not values:
            return True
        try:
            rendered = record.getMessage()
        except Exception:  # noqa: BLE001 - malformed args: render defensively
            rendered = str(record.msg)
        parts = [rendered]
        if record.exc_info and record.exc_info[1] is not None:
            parts.append(repr(record.exc_info[1]))
        if record.exc_text:
            parts.append(record.exc_text)
        if any(_contains_sensitive(p, values) for p in parts):
            record.msg = REDACTED_RECORD_MESSAGE
            record.args = None
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


_configured = False


def configure_logging(level: str = "INFO") -> None:
    """Idempotent root logging setup with the sensitive-data filter on every root handler."""
    global _configured
    root = logging.getLogger()
    if not _configured:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root.addHandler(handler)
        _configured = True
    root.setLevel(level.upper())
    install_filter(root)


def install_filter(logger: logging.Logger) -> None:
    for h in logger.handlers:
        if not any(isinstance(f, SensitiveDataFilter) for f in h.filters):
            h.addFilter(SensitiveDataFilter())
