"""Fail-closed Bearer auth and unauthenticated /healthz ASGI middleware."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable
from typing import Any

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]

_HEALTHZ_BODY = b'{"status": "ok"}'
_UNAUTHORIZED_BODY = b'{"error": "unauthorized"}'
_METHOD_NOT_ALLOWED_BODY = b'{"error": "method_not_allowed"}'


async def _send_json(
    send: ASGISend,
    *,
    status: int,
    body: bytes,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _extract_bearer_token(raw_headers: list[tuple[bytes, bytes]]) -> str | None:
    auth_values = [
        value.decode("latin-1") for name, value in raw_headers if name.lower() == b"authorization"
    ]
    if len(auth_values) != 1:
        return None
    parts = auth_values[0].split(" ")
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer" or not token:
        return None
    return token


class BearerAuthHealthMiddleware:
    """Pure ASGI middleware enforcing Bearer auth on all routes except GET /healthz."""

    def __init__(self, app: ASGIApp, *, auth_token: str) -> None:
        if not auth_token or not auth_token.strip():
            raise ValueError("auth_token must be a non-empty string.")
        self._app = app
        self._expected_token_bytes = auth_token.encode("utf-8")

    async def __call__(self, scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope_type == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope_type != "http":
            raise RuntimeError(f"Unsupported ASGI scope type: {scope_type!r}")

        path = scope.get("path", "")
        method = scope.get("method", "").upper()

        if path == "/healthz":
            if method == "GET":
                await _send_json(send, status=200, body=_HEALTHZ_BODY)
            else:
                await _send_json(
                    send,
                    status=405,
                    body=_METHOD_NOT_ALLOWED_BODY,
                    extra_headers=[(b"allow", b"GET")],
                )
            return

        presented = _extract_bearer_token(list(scope.get("headers", ())))
        if presented is None or not hmac.compare_digest(
            presented.encode("utf-8"), self._expected_token_bytes
        ):
            await _send_json(
                send,
                status=401,
                body=_UNAUTHORIZED_BODY,
                extra_headers=[(b"www-authenticate", b"Bearer")],
            )
            return

        await self._app(scope, receive, send)
