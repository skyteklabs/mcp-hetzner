"""Tests for configuration loading, validation, and redacted stderr logging."""

from __future__ import annotations

import importlib
import logging
import sys

import pytest

from mcp_hetzner.config import (
    DEFAULT_ALLOWED_HOSTS,
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEFAULT_TIMEOUT_SECONDS,
    ConfigError,
    RedactingFilter,
    SecretRedactor,
    load_config,
)

VALID_AUTH_TOKEN = "a" * 32


def test_import_server_has_no_side_effects(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("HCLOUD_TOKEN", raising=False)
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    module = importlib.import_module("mcp_hetzner.server")
    importlib.reload(module)
    captured = capsys.readouterr()
    assert captured.out == ""


def test_load_config_defaults_stdio() -> None:
    cfg = load_config(environ={"HCLOUD_TOKEN": "test-hcloud-token"})
    assert cfg.hcloud_token == "test-hcloud-token"
    assert cfg.transport == "stdio"
    assert cfg.host == DEFAULT_HOST
    assert cfg.port == DEFAULT_PORT
    assert cfg.read_only is True
    assert cfg.mcp_auth_token is None
    assert cfg.allowed_hosts == list(DEFAULT_ALLOWED_HOSTS)
    assert cfg.hcloud_timeout_seconds == DEFAULT_TIMEOUT_SECONDS


@pytest.mark.parametrize("token", [None, "", "   ", "\t\n"])
def test_missing_or_blank_hcloud_token_fails(token: str | None) -> None:
    env: dict[str, str] = {}
    if token is not None:
        env["HCLOUD_TOKEN"] = token
    with pytest.raises(ConfigError, match="HCLOUD_TOKEN"):
        load_config(environ=env)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("true", True),
        ("TRUE", True),
        ("1", True),
        (" false ", False),
        ("0", False),
    ],
)
def test_read_only_strict_bool_valid(raw: str, expected: bool) -> None:
    cfg = load_config(environ={"HCLOUD_TOKEN": "tok", "HETZNER_MCP_READ_ONLY": raw})
    assert cfg.read_only is expected


@pytest.mark.parametrize("raw", ["", "yes", "no", "on", "off", "2", "true1"])
def test_read_only_strict_bool_rejects_invalid(raw: str) -> None:
    with pytest.raises(ConfigError, match="HETZNER_MCP_READ_ONLY"):
        load_config(environ={"HCLOUD_TOKEN": "tok", "HETZNER_MCP_READ_ONLY": raw})


@pytest.mark.parametrize("transport", ["sse", "http", "websocket", ""])
def test_invalid_transport_rejected(transport: str) -> None:
    with pytest.raises(ConfigError, match="Invalid transport"):
        load_config(environ={"HCLOUD_TOKEN": "tok", "MCP_TRANSPORT": transport})


@pytest.mark.parametrize(
    "auth_token",
    [
        None,
        "",
        "   ",
        "short-token",
        "a" * 31,
        " " * 40,
        " " + "a" * 32,
        "a" * 32 + " ",
        "a" * 16 + " " + "b" * 16,
        "a" * 16 + "\n" + "b" * 16,
        "a" * 16 + "\t" + "b" * 16,
        "é" * 32,
        "a" * 31 + "é",
    ],
)
def test_streamable_http_fails_closed_without_strong_auth_token(auth_token: str | None) -> None:
    env = {"HCLOUD_TOKEN": "tok", "MCP_TRANSPORT": "streamable-http"}
    if auth_token is not None:
        env["MCP_AUTH_TOKEN"] = auth_token
    with pytest.raises(ConfigError, match="MCP_AUTH_TOKEN"):
        load_config(environ=env)


def test_streamable_http_accepts_strong_auth_token_and_overrides() -> None:
    cfg = load_config(
        environ={
            "HCLOUD_TOKEN": "tok",
            "MCP_TRANSPORT": "stdio",
            "MCP_HOST": "127.0.0.2",
            "MCP_PORT": "9000",
            "MCP_AUTH_TOKEN": VALID_AUTH_TOKEN,
            "MCP_ALLOWED_HOSTS": "mcp.example.com:443, 127.0.0.1:8080",
            "HCLOUD_TIMEOUT_SECONDS": "45.5",
        },
        transport_override="streamable-http",
        host_override="127.0.0.1",
        port_override=8081,
    )
    assert cfg.transport == "streamable-http"
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8081
    assert cfg.mcp_auth_token == VALID_AUTH_TOKEN
    assert cfg.allowed_hosts == ["mcp.example.com:443", "127.0.0.1:8080"]
    assert cfg.hcloud_timeout_seconds == 45.5


@pytest.mark.parametrize("raw_timeout", ["0", "0.9", "-5", "120.1", "abc"])
def test_timeout_out_of_range_rejected(raw_timeout: str) -> None:
    with pytest.raises(ConfigError, match="HCLOUD_TIMEOUT_SECONDS"):
        load_config(environ={"HCLOUD_TOKEN": "tok", "HCLOUD_TIMEOUT_SECONDS": raw_timeout})


@pytest.mark.parametrize("raw_port", ["0", "-1", "65536", "not-a-port"])
def test_invalid_port_rejected(raw_port: str) -> None:
    with pytest.raises(ConfigError, match="Port|port"):
        load_config(environ={"HCLOUD_TOKEN": "tok", "MCP_PORT": raw_port})


def test_secret_redactor_and_logging_filter() -> None:
    hcloud_secret = "hcloud_live_secret_value_123456"
    auth_secret = "mcp_auth_secret_value_0123456789abcdef"
    redactor = SecretRedactor(secrets=(hcloud_secret, auth_secret))

    raw = f"Failed with {hcloud_secret}, token={auth_secret}, header=Bearer some_other_secret_token"
    scrubbed = redactor.redact(raw)
    assert hcloud_secret not in scrubbed
    assert auth_secret not in scrubbed
    assert "some_other_secret_token" not in scrubbed
    assert "Bearer [REDACTED]" in scrubbed

    log_filter = RedactingFilter(redactor)
    record = logging.LogRecord(
        name="test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Auth failed: %s and bearer %s",
        args=(hcloud_secret, auth_secret),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    rendered = record.getMessage()
    assert hcloud_secret not in rendered
    assert auth_secret not in rendered


def test_main_exits_nonzero_on_config_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from mcp_hetzner.server import main

    monkeypatch.delenv("HCLOUD_TOKEN", raising=False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda **kwargs: False)
    with pytest.raises(SystemExit) as exc_info:
        main(["--transport", "stdio"])
    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Configuration error" in captured.err


def test_stderr_only_stream_handler() -> None:
    from mcp_hetzner.config import RedactingFormatter, configure_logging

    configure_logging(SecretRedactor())
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0], logging.StreamHandler)
    assert root.handlers[0].stream is sys.stderr
    assert isinstance(root.handlers[0].formatter, RedactingFormatter)


def test_exc_info_logging_redacts_all_secrets() -> None:
    import io

    from mcp_hetzner.config import RedactingFormatter

    hcloud_secret = "hcloud-" + "h" * 24
    auth_secret = "auth-" + "a" * 32
    bearer_secret = "bearer-" + "b" * 24
    redactor = SecretRedactor(secrets=(hcloud_secret, auth_secret))

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter(redactor, "%(levelname)s %(name)s: %(message)s"))

    test_logger = logging.getLogger("mcp_hetzner.test_exc_redaction")
    test_logger.handlers = [handler]
    test_logger.propagate = False
    test_logger.setLevel(logging.ERROR)

    try:
        raise RuntimeError(
            f"boom hcloud={hcloud_secret} auth={auth_secret} header=Bearer {bearer_secret}"
        )
    except RuntimeError:
        test_logger.error("boom", exc_info=True)

    output = stream.getvalue()
    assert "RuntimeError" in output
    assert hcloud_secret not in output
    assert auth_secret not in output
    assert bearer_secret not in output
    assert "Bearer [REDACTED]" in output
    assert "[REDACTED]" in output
