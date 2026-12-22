"""Tests for Streamable HTTP fail-closed Bearer auth, /healthz, and DNS rebinding protection."""

from __future__ import annotations

from unittest.mock import MagicMock

from starlette.testclient import TestClient

from mcp_hetzner.config import ServerConfig
from mcp_hetzner.server import create_http_app

VALID_TOKEN = "t" * 32


def _make_config() -> ServerConfig:
    return ServerConfig(
        hcloud_token="test-hcloud-token",
        transport="streamable-http",
        host="127.0.0.1",
        port=8080,
        read_only=True,
        mcp_auth_token=VALID_TOKEN,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
    )


def test_healthz_is_unauthenticated_and_minimal() -> None:
    app = create_http_app(_make_config(), client=MagicMock())
    with TestClient(app, base_url="http://127.0.0.1:8080") as client:
        resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert set(resp.json().keys()) == {"status"}


def test_healthz_rejects_non_get() -> None:
    app = create_http_app(_make_config(), client=MagicMock())
    with TestClient(app, base_url="http://127.0.0.1:8080") as client:
        resp = client.post("/healthz")
    assert resp.status_code == 405
    assert resp.headers.get("allow") == "GET"


def test_mcp_and_other_routes_fail_closed_without_valid_bearer() -> None:
    app = create_http_app(_make_config(), client=MagicMock())
    with TestClient(app, base_url="http://127.0.0.1:8080") as client:
        for path in ("/mcp", "/unknown"):
            resp = client.post(path)
            assert resp.status_code == 401
            assert resp.headers.get("www-authenticate") == "Bearer"
            assert resp.json() == {"error": "unauthorized"}

        bad_headers = [
            {"Authorization": "Basic dXNlcjpwYXNz"},
            {"Authorization": "Bearer " + "w" * 32},
            {"Authorization": f"Bearer  {VALID_TOKEN}"},
            {"Authorization": f"Bearer {VALID_TOKEN} extra"},
            {"Authorization": "Bearer "},
        ]
        for headers in bad_headers:
            resp = client.post("/mcp", headers=headers)
            assert resp.status_code == 401
            assert resp.headers.get("www-authenticate") == "Bearer"
            assert resp.json() == {"error": "unauthorized"}


def test_valid_bearer_reaches_mcp_and_dns_rebinding_blocks_bad_host() -> None:
    app = create_http_app(_make_config(), client=MagicMock())
    with TestClient(app, base_url="http://127.0.0.1:8080") as client:
        # Case-insensitive "bearer" scheme passes auth middleware and initializes MCP session
        resp_ok_auth = client.post(
            "/mcp",
            headers={
                "Authorization": f"bearer {VALID_TOKEN}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert resp_ok_auth.status_code == 200

        # Disallowed Host header is rejected by DNS rebinding protection even with valid Bearer
        resp_bad_host = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {VALID_TOKEN}",
                "Accept": "application/json, text/event-stream",
                "Host": "evil.example:8080",
            },
            json={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
        )
        assert resp_bad_host.status_code == 421


def test_middleware_only_bypasses_lifespan_and_rejects_other_non_http_scopes() -> None:
    import asyncio

    import pytest

    from mcp_hetzner.auth import BearerAuthHealthMiddleware

    inner_calls: list[str] = []

    async def fake_app(scope: dict[str, object], receive: object, send: object) -> None:
        inner_calls.append(str(scope.get("type")))

    middleware = BearerAuthHealthMiddleware(fake_app, auth_token=VALID_TOKEN)

    async def noop_receive() -> dict[str, object]:
        return {}

    sent_messages: list[dict[str, object]] = []

    async def capture_send(message: dict[str, object]) -> None:
        sent_messages.append(message)

    # lifespan passes through
    asyncio.run(middleware({"type": "lifespan"}, noop_receive, capture_send))
    assert inner_calls == ["lifespan"]
    assert sent_messages == []

    # websocket fails closed with policy violation (1008) without reaching inner app
    asyncio.run(middleware({"type": "websocket", "path": "/mcp"}, noop_receive, capture_send))
    assert inner_calls == ["lifespan"]
    assert sent_messages == [{"type": "websocket.close", "code": 1008}]

    # unknown scope fails closed with RuntimeError without reaching inner app
    with pytest.raises(RuntimeError, match="Unsupported ASGI scope type"):
        asyncio.run(middleware({"type": "custom"}, noop_receive, capture_send))
    assert inner_calls == ["lifespan"]
