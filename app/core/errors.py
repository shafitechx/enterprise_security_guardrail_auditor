"""Single structured error shape for every response: {"error": {"code": "...", "message": "..."}}.

FastAPI's default {"detail": [...]} must never leak (REQUIREMENTS §14.1). Raw exception text is never returned.
"""
from __future__ import annotations

import logging
from enum import StrEnum
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("guardrail.errors")


class ErrorCode(StrEnum):
    VALIDATION_ERROR = "VALIDATION_ERROR"
    UNKNOWN_EVALUATOR = "UNKNOWN_EVALUATOR"
    INVALID_PARAMETERS = "INVALID_PARAMETERS"
    IMMUTABLE_FIELD = "IMMUTABLE_FIELD"
    INVALID_STATUS_TRANSITION = "INVALID_STATUS_TRANSITION"
    CONTROL_ARCHIVED = "CONTROL_ARCHIVED"
    POLICY_EMPTY = "POLICY_EMPTY"
    POLICY_NOT_ACTIVE = "POLICY_NOT_ACTIVE"
    POLICY_NO_ACTIVE_CONTROLS = "POLICY_NO_ACTIVE_CONTROLS"
    INVALID_EXTENSION = "INVALID_EXTENSION"
    EMPTY_FILE = "EMPTY_FILE"
    INVALID_ENCODING = "INVALID_ENCODING"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    PARSE_ERROR = "PARSE_ERROR"
    NOT_FOUND = "NOT_FOUND"
    INTERNAL_ERROR = "INTERNAL_ERROR"


HTTP_STATUS: dict[ErrorCode, int] = {code: 422 for code in ErrorCode}
HTTP_STATUS[ErrorCode.NOT_FOUND] = 404
HTTP_STATUS[ErrorCode.INTERNAL_ERROR] = 500

INTERNAL_ERROR_MESSAGE = "An unexpected error occurred."


class AppError(Exception):
    """Domain error mapped to the structured shape. ``message`` must already be safe (no source/secret text)."""

    def __init__(self, code: ErrorCode, message: str, *, extra: dict[str, Any] | None = None,
                 status_code: int | None = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.message = message
        self.extra = extra or {}
        self.status_code = status_code or HTTP_STATUS[code]


def error_body(code: ErrorCode | str, message: str, **extra: Any) -> dict[str, Any]:
    return {"error": {"code": str(code), "message": message, **extra}}


def error_response(code: ErrorCode, message: str, status_code: int | None = None, **extra: Any) -> JSONResponse:
    return JSONResponse(status_code=status_code or HTTP_STATUS[code], content=error_body(code, message, **extra))


def _validation_message(exc: RequestValidationError) -> str:
    """Describe failing locations and error types only — never echo submitted input values."""
    parts = []
    for err in exc.errors()[:10]:
        loc = ".".join(str(p) for p in err.get("loc", ()) if p not in ("body",)) or "request"
        parts.append(f"{loc}: {err.get('type', 'invalid')}")
    return "Request validation failed: " + "; ".join(parts) if parts else "Request validation failed."


async def _app_error_handler(_request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content=error_body(exc.code, exc.message, **exc.extra))


async def _validation_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    return error_response(ErrorCode.VALIDATION_ERROR, _validation_message(exc))


async def _http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
    if exc.status_code == 404:
        return error_response(ErrorCode.NOT_FOUND, "Resource not found.")
    if exc.status_code >= 500:
        return error_response(ErrorCode.INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE)
    # Other client errors (e.g. 405) keep their HTTP status but use the catalogue code VALIDATION_ERROR (D29).
    return error_response(ErrorCode.VALIDATION_ERROR, "The request is not valid for this endpoint.",
                          status_code=exc.status_code)


async def _unhandled_handler(_request: Request, exc: Exception) -> JSONResponse:
    # Log the exception type only: messages/tracebacks may carry source fragments.
    logger.error("Unhandled exception: %s", type(exc).__name__)
    return error_response(ErrorCode.INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE)


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _app_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, _validation_handler)  # type: ignore[arg-type]
    app.add_exception_handler(StarletteHTTPException, _http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, _unhandled_handler)
