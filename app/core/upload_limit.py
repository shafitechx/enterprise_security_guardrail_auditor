"""Upload size limit for POST /api/scans (REQUIREMENTS §12, U8; design D4 = spike item 11 "v2").

FastAPI/Starlette parse and spool the whole multipart body before the route handler runs, so the handler is too
late. This pure ASGI middleware runs first, for ``POST /api/scans`` only:

1. reject an honest, oversized ``Content-Length`` immediately (never relied on alone);
2. buffer the raw body, bounded at ``limit + MULTIPART_ALLOWANCE``;
3. measure every multipart part with python-multipart's streaming parser while buffering;
4. if any part exceeds ``limit`` or the body exceeds the bound → 422 ``FILE_TOO_LARGE``; the app, and therefore
   Starlette's form parser, never runs;
5. otherwise replay the buffered body to the app unchanged.

The effective limit is ``MAX_UPLOAD_BYTES`` from the environment, else the stored setting (D27), read per request.
The handler re-checks the decoded file size (defence in depth).
"""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

import anyio
from python_multipart.multipart import MultipartParser, parse_options_header

from app.core.errors import ErrorCode, error_body

MULTIPART_ALLOWANCE = 16 * 1024  # framing allowance (D4, Q5)
UPLOAD_PATH = "/api/scans"
TOO_LARGE_MESSAGE = "The uploaded file exceeds the maximum upload size."

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


def _effective_limit(scope: Scope) -> int:
    from app.services.settings import effective_max_upload_bytes  # local: avoid import cycle at app start

    state = scope["app"].state
    with state.session_factory() as session:
        limit, _source = effective_max_upload_bytes(session, state.settings)
    return limit


class UploadLimitMiddleware:
    def __init__(self, app: Callable[..., Awaitable[None]],
                 limit_provider: Callable[[Scope], int] = _effective_limit) -> None:
        self.app = app
        self.limit_provider = limit_provider

    @staticmethod
    def applies(scope: Scope) -> bool:
        return (scope["type"] == "http" and scope.get("method") == "POST"
                and scope.get("path", "").rstrip("/") == UPLOAD_PATH)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not self.applies(scope):
            await self.app(scope, receive, send)
            return
        limit = await anyio.to_thread.run_sync(self.limit_provider, scope)
        max_body = limit + MULTIPART_ALLOWANCE
        headers = dict(scope.get("headers", []))
        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > max_body:
            await self._reject(send)
            return

        ctype, options = parse_options_header(headers.get(b"content-type", b""))
        part_sizes: list[int] = []
        parser: MultipartParser | None = None
        if ctype == b"multipart/form-data" and b"boundary" in options:
            def on_part_begin() -> None:
                part_sizes.append(0)

            def on_part_data(data: bytes, start: int, end: int) -> None:
                part_sizes[-1] += end - start

            parser = MultipartParser(options[b"boundary"],
                                     {"on_part_begin": on_part_begin, "on_part_data": on_part_data})

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > max_body:
                await self._reject(send)
                return
            if parser is not None and body:
                try:
                    parser.write(body)
                except Exception:  # noqa: BLE001 - malformed multipart: the app returns its own validation error
                    parser = None
                if part_sizes and max(part_sizes) > limit:
                    await self._reject(send)
                    return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(send: Send) -> None:
        body = json.dumps(error_body(ErrorCode.FILE_TOO_LARGE, TOO_LARGE_MESSAGE)).encode()
        await send({"type": "http.response.start", "status": 422,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
