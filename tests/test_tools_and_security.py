"""Tests for tool gating, create_server hardening, and error sanitization."""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from hcloud import APIException

from mcp_hetzner.config import SecretRedactor, ServerConfig
from mcp_hetzner.server import create_app, sanitize_error

READ_ONLY_TOOLS = {
    "list_servers",
    "get_server",
    "list_images",
    "list_server_types",
    "list_locations",
    "list_firewalls",
    "get_firewall",
    "list_volumes",
    "get_volume",
    "list_ssh_keys",
    "get_ssh_key",
}

MUTATING_TOOLS = {
    "create_server",
    "delete_server",
    "power_on",
    "power_off",
    "reboot",
    "create_firewall",
    "update_firewall",
    "delete_firewall",
    "set_firewall_rules",
    "apply_firewall_to_resources",
    "remove_firewall_from_resources",
    "create_volume",
    "delete_volume",
    "attach_volume",
    "detach_volume",
    "resize_volume",
    "create_ssh_key",
    "update_ssh_key",
    "delete_ssh_key",
}


def _registered_tool_names(app: object) -> set[str]:
    tools = asyncio.run(app.list_tools())  # type: ignore[attr-defined]
    return {tool.name for tool in tools}


def test_read_only_mode_registers_only_11_read_tools() -> None:
    cfg = ServerConfig(hcloud_token="tok", read_only=True)
    app = create_app(cfg, client=MagicMock())
    names = _registered_tool_names(app)
    assert names == READ_ONLY_TOOLS
    assert names.isdisjoint(MUTATING_TOOLS)


def test_read_write_mode_registers_all_30_tools() -> None:
    cfg = ServerConfig(hcloud_token="tok", read_only=False)
    app = create_app(cfg, client=MagicMock())
    names = _registered_tool_names(app)
    assert names == READ_ONLY_TOOLS | MUTATING_TOOLS
    assert len(names) == 30


def test_create_app_passes_timeout_to_hcloud_client() -> None:
    cfg = ServerConfig(hcloud_token="my-token", hcloud_timeout_seconds=42.0)
    with patch("mcp_hetzner.server.Client") as mock_client_cls:
        create_app(cfg)
        mock_client_cls.assert_called_once_with(token="my-token", timeout=42.0)


def test_create_server_aborts_on_missing_ssh_keys_and_never_calls_get_all() -> None:
    mock_client = MagicMock()
    mock_client.server_types.get_by_name.return_value = SimpleNamespace(name="cx22")
    mock_client.images.get_by_name.return_value = SimpleNamespace(name="ubuntu-24.04")
    mock_client.locations.get_by_name.return_value = SimpleNamespace(name="nbg1")
    mock_client.ssh_keys.get_by_id.side_effect = lambda key_id: (
        SimpleNamespace(id=1) if key_id == 1 else None
    )

    cfg = ServerConfig(hcloud_token="tok", read_only=False)
    app = create_app(cfg, client=mock_client)

    result = asyncio.run(
        app.call_tool(
            "create_server",
            {
                "params": {
                    "name": "web-01",
                    "server_type": "cx22",
                    "image": "ubuntu-24.04",
                    "location": "nbg1",
                    "ssh_keys": [1, 99],
                }
            },
        )
    )
    structured = result.structured_content
    assert structured is not None
    assert "error" in structured
    assert "99" in structured["error"]
    mock_client.servers.create.assert_not_called()
    mock_client.server_types.get_all.assert_not_called()
    mock_client.images.get_all.assert_not_called()
    mock_client.locations.get_all.assert_not_called()


def test_create_server_strips_root_password_from_response() -> None:
    mock_client = MagicMock()
    mock_client.server_types.get_by_name.return_value = SimpleNamespace(name="cx22")
    mock_client.images.get_by_name.return_value = SimpleNamespace(name="ubuntu-24.04")
    mock_client.locations.get_by_name.return_value = SimpleNamespace(name="nbg1")
    mock_client.ssh_keys.get_by_id.return_value = SimpleNamespace(id=7)

    fake_server = SimpleNamespace(
        id=101,
        name="web-01",
        status="initializing",
        created=None,
        server_type=SimpleNamespace(name="cx22"),
        image=SimpleNamespace(name="ubuntu-24.04"),
        datacenter=SimpleNamespace(name="nbg1-dc3", location=SimpleNamespace(name="nbg1")),
        public_net=SimpleNamespace(ipv4=SimpleNamespace(ip="1.2.3.4"), ipv6=None),
        included_traffic=0,
        outgoing_traffic=0,
        ingoing_traffic=0,
        backup_window=None,
        rescue_enabled=False,
        locked=False,
        protection={"delete": False, "rebuild": False},
        labels={},
        volumes=[],
    )
    fake_action = SimpleNamespace(
        id=55,
        status="running",
        command="create_server",
        progress=0,
        error=None,
        started=None,
        finished=None,
    )
    mock_client.servers.create.return_value = SimpleNamespace(
        server=fake_server,
        action=fake_action,
        root_password="LEAKED-ROOT-PASSWORD",
    )

    cfg = ServerConfig(hcloud_token="tok", read_only=False)
    app = create_app(cfg, client=mock_client)

    result = asyncio.run(
        app.call_tool(
            "create_server",
            {
                "params": {
                    "name": "web-01",
                    "server_type": "cx22",
                    "image": "ubuntu-24.04",
                    "location": "nbg1",
                    "ssh_keys": [7],
                }
            },
        )
    )
    structured = result.structured_content
    assert structured is not None
    assert "root_password" not in structured
    assert "LEAKED-ROOT-PASSWORD" not in str(structured)
    assert structured["server"]["id"] == 101


def test_sanitize_error_redacts_secrets_and_hides_internal_details(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "super_secret_hcloud_token_987654321"
    redactor = SecretRedactor(secrets=(secret,))

    with caplog.at_level(logging.WARNING, logger="mcp_hetzner.server"):
        api_err = sanitize_error(
            APIException(code="unauthorized", message=f"Invalid token {secret}", details=None),
            "list_servers",
            redactor=redactor,
        )
        assert secret not in api_err["error"]
        assert "unauthorized" in api_err["error"]

        internal_err = sanitize_error(
            RuntimeError(f"Connection crashed with Bearer {secret}"),
            "list_servers",
            redactor=redactor,
        )
        assert internal_err == {"error": "list_servers failed due to an internal error"}

    for record in caplog.records:
        assert secret not in record.getMessage()


def test_read_only_mode_rejects_delete_server_invocation() -> None:
    mock_client = MagicMock()
    cfg = ServerConfig(hcloud_token="tok", read_only=True)
    app = create_app(cfg, client=mock_client)

    with pytest.raises(Exception, match="Unknown tool|not found|delete_server"):
        asyncio.run(app.call_tool("delete_server", {"params": {"server_id": 1}}))

    mock_client.servers.get_by_id.assert_not_called()
    mock_client.servers.delete.assert_not_called()


def test_stdio_jsonrpc_framing_emits_zero_non_json_bytes_on_stdout() -> None:
    import json
    import os
    import subprocess
    import sys

    init_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        }
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HCLOUD_TOKEN": "dummy_stdio_unit_token",
    }
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_hetzner", "--transport", "stdio"],
        input=init_req + "\n",
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    lines = [line for line in proc.stdout.splitlines() if line]
    assert len(lines) >= 1
    for line in lines:
        payload = json.loads(line)
        assert payload["jsonrpc"] == "2.0"
    assert proc.stdout == "\n".join(lines) + "\n"
