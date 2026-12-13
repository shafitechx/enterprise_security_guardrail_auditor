"""Phase 0 spike item 11: multipart buffering and request-body size limit (REQUIREMENTS §12).

Throwaway; not application code. Starts a real uvicorn server on 127.0.0.1 in a thread and sends
multipart uploads over real HTTP. Instrumentation:
  * starlette.formparsers.MultiPartParser.parse is wrapped to record whether multipart parsing began.
  * the route handler records whether it ran.
  * the ASGI middleware records how many body bytes it let through before aborting.

Two middleware designs are compared: v1 = pass-through stream counter; v2 = bounded buffer +
per-part measurement with python-multipart, then replay (added after v1 results; see results/upload_limit.json).
Scenarios (v1 rows first):
  1. No middleware, 1 MiB + 1 byte file → does the handler run only after the whole body is parsed and spooled?
  2. With middleware, oversized file, Content-Length sent → rejected before parsing?
  3. With middleware, oversized file, chunked (no Content-Length) → rejected before parsing?
  4. With middleware, small file → passes through normally.
  5. With middleware, a lying Content-Length (claims small, sends big) → still rejected?
Run: .venv/bin/python spikes/upload_limit_spike.py
"""
from __future__ import annotations

import json
import socket
import threading
import time
from importlib.metadata import version
from pathlib import Path

import httpx
import starlette.formparsers as fp
import uvicorn
from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import JSONResponse

RESULTS = Path(__file__).parent / "results"
LIMIT = 1_048_576            # 1 MiB
ALLOWANCE = 16 * 1024        # multipart framing allowance
STATE: dict = {}


def reset() -> None:
    STATE.clear()
    STATE.update(parser_started=False, handler_ran=False, handler_file_size=None, max_part_size=None,
                 bytes_passed_to_app=0, middleware_rejected=False)


_orig_parse = fp.MultiPartParser.parse


async def _instrumented_parse(self):  # type: ignore[no-untyped-def]
    STATE["parser_started"] = True
    return await _orig_parse(self)


fp.MultiPartParser.parse = _instrumented_parse  # type: ignore[assignment]


class TooLarge(Exception):
    pass


class UploadSizeLimitMiddleware:
    """Pure ASGI middleware: count raw body bytes; abort once LIMIT + ALLOWANCE is exceeded."""

    def __init__(self, app, path: str = "/upload", max_body: int = LIMIT + ALLOWANCE):
        self.app, self.path, self.max_body = app, path, max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] != self.path or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        # early reject on an honest, oversized Content-Length (not relied on)
        for k, v in scope.get("headers", []):
            if k == b"content-length" and v.isdigit() and int(v) > self.max_body:
                STATE["middleware_rejected"] = "content-length"
                return await self._reject(send)
        received = 0
        response_started = False

        async def counting_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body:
                    raise TooLarge()
                STATE["bytes_passed_to_app"] = received
            return message

        async def tracking_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except TooLarge:
            STATE["middleware_rejected"] = "stream-count"
            if not response_started:
                await self._reject(send)

    @staticmethod
    async def _reject(send):
        body = json.dumps({"error": {"code": "FILE_TOO_LARGE", "message": "Upload exceeds limit"}}).encode()
        await send({"type": "http.response.start", "status": 422,
                    "headers": [(b"content-type", b"application/json"), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})


class BufferingUploadLimitMiddleware:
    """Design v2: buffer the raw body (bounded) BEFORE the app runs, measure each multipart part with
    python-multipart's streaming parser, reject if any part > LIMIT or the body > LIMIT + ALLOWANCE,
    otherwise replay the buffered body to the app. The app (and Starlette's form parser) never runs
    for a rejected request."""

    def __init__(self, app, path: str = "/upload", limit: int = LIMIT, allowance: int = ALLOWANCE):
        self.app, self.path, self.limit, self.max_body = app, path, limit, limit + allowance

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] != self.path or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        from python_multipart.multipart import MultipartParser, parse_options_header
        headers = dict(scope.get("headers", []))
        cl = headers.get(b"content-length", b"")
        if cl.isdigit() and int(cl) > self.max_body:
            STATE["middleware_rejected"] = "content-length"
            return await UploadSizeLimitMiddleware._reject(send)
        ctype, opts = parse_options_header(headers.get(b"content-type", b""))
        part_sizes: list[int] = []
        parser = None
        if ctype == b"multipart/form-data" and b"boundary" in opts:
            def on_part_begin():
                part_sizes.append(0)
            def on_part_data(data, start, end):
                part_sizes[-1] += end - start
            parser = MultipartParser(opts[b"boundary"], {"on_part_begin": on_part_begin, "on_part_data": on_part_data})
        chunks, total = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > self.max_body:
                STATE["middleware_rejected"] = "body-total"
                return await UploadSizeLimitMiddleware._reject(send)
            if parser is not None and body:
                try:
                    parser.write(body)
                except Exception:  # malformed multipart: let the app produce its own validation error
                    parser = None
                if part_sizes and max(part_sizes) > self.limit:
                    STATE["middleware_rejected"] = "part-size"
                    return await UploadSizeLimitMiddleware._reject(send)
            chunks.append(body)
            if not message.get("more_body", False):
                break
        STATE["bytes_passed_to_app"] = total
        STATE["max_part_size"] = max(part_sizes) if part_sizes else None
        replayed = False
        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()
        await self.app(scope, replay_receive, send)


def make_app(with_middleware) -> FastAPI:
    app = FastAPI()

    @app.post("/upload")
    async def upload(file: UploadFile = File(...), policy_id: int = Form(...)):
        STATE["handler_ran"] = True
        data = await file.read()
        STATE["handler_file_size"] = len(data)
        return JSONResponse({"size": len(data), "policy_id": policy_id})

    if with_middleware == "v1":
        app.add_middleware(UploadSizeLimitMiddleware)  # type: ignore[arg-type]
    elif with_middleware == "v2":
        app.add_middleware(BufferingUploadLimitMiddleware)  # type: ignore[arg-type]
    return app


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(app: FastAPI) -> tuple[uvicorn.Server, int]:
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    return server, port


def multipart_body(file_bytes: bytes) -> tuple[bytes, str]:
    boundary = "spikeboundary7MA4YWxkTrZu0gW"
    parts = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"policy_id\"\r\n\r\n1\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"main.tf\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + file_bytes + f"\r\n--{boundary}--\r\n".encode()
    return parts, f"multipart/form-data; boundary={boundary}"


def send(port: int, file_size: int, mode: str) -> dict:
    body, ctype = multipart_body(b"#" * file_size)
    url = f"http://127.0.0.1:{port}/upload"
    headers = {"content-type": ctype}
    try:
        if mode == "content-length":
            r = httpx.post(url, content=body, headers=headers, timeout=10)
        elif mode == "chunked":
            def gen():
                for i in range(0, len(body), 64 * 1024):
                    yield body[i:i + 64 * 1024]
            r = httpx.post(url, content=gen(), headers=headers, timeout=10)
        elif mode == "lying-content-length":
            # raw socket: claim a small Content-Length but stream a large body
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                head = (f"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: {ctype}\r\n"
                        f"Content-Length: 100\r\n\r\n").encode()
                s.sendall(head)
                try:
                    s.sendall(body)
                except OSError as exc:
                    return {"client_error": type(exc).__name__}
                resp = s.recv(4096).decode(errors="replace")
                return {"raw_status_line": resp.splitlines()[0] if resp else None}
        else:
            raise ValueError(mode)
        return {"status": r.status_code, "body": r.text[:200]}
    except httpx.HTTPError as exc:
        return {"client_error": f"{type(exc).__name__}"}


def main() -> None:
    meta = {v: version(v) for v in ("fastapi", "starlette", "python-multipart", "uvicorn", "httpx")}
    print(json.dumps(meta))
    scenarios = [
        ("1_no_middleware_oversized", None, LIMIT + 1, "content-length"),
        ("2_v1_streamcount_oversized_content_length", "v1", LIMIT + 1, "content-length"),
        ("3_v1_streamcount_oversized_chunked", "v1", LIMIT + 1, "chunked"),
        ("4_v1_streamcount_small_file", "v1", 1024, "content-length"),
        ("5_v1_lying_content_length", "v1", LIMIT + 1, "lying-content-length"),
        ("6_v2_buffered_oversized_LIMIT+1_content_length", "v2", LIMIT + 1, "content-length"),
        ("7_v2_buffered_oversized_LIMIT+1_chunked", "v2", LIMIT + 1, "chunked"),
        ("8_v2_buffered_exactly_LIMIT_chunked", "v2", LIMIT, "chunked"),
        ("9_v2_buffered_small_file", "v2", 1024, "content-length"),
        ("10_v2_buffered_5MiB_chunked", "v2", 5 * LIMIT, "chunked"),
        ("11_v2_lying_content_length", "v2", LIMIT + 1, "lying-content-length"),
    ]
    out = {"versions": meta, "limit": LIMIT, "allowance": ALLOWANCE, "scenarios": {}}
    servers = {}
    for name, with_mw, size, mode in scenarios:
        if with_mw not in servers:
            servers[with_mw] = serve(make_app(with_mw))
        _server, port = servers[with_mw]
        reset()
        client = send(port, size, mode)
        time.sleep(0.2)
        out["scenarios"][name] = {"file_size": size, "mode": mode, "client": client, "server": dict(STATE)}
        print(name, json.dumps(out["scenarios"][name]))
    for server, _ in servers.values():
        server.should_exit = True
    (RESULTS / "upload_limit.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
