"""Configuration loading, validation, and redacted stderr logging."""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_TRANSPORT = "stdio"
DEFAULT_TIMEOUT_SECONDS = 30.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 120.0
MIN_AUTH_TOKEN_LENGTH = 32
DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = (
    "127.0.0.1:*",
    "localhost:*",
    "[::1]:*",
)
VALID_TRANSPORTS: frozenset[str] = frozenset({"stdio", "streamable-http"})

_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")


class ConfigError(ValueError):
    """Raised when server configuration is missing or invalid."""


def parse_strict_bool(value: str, *, env_name: str) -> bool:
    """Parse a strict boolean string ('true'/'1' or 'false'/'0')."""
    normalized = value.strip().lower()
    if normalized in {"true", "1"}:
        return True
    if normalized in {"false", "0"}:
        return False
    raise ConfigError(
        f"Invalid boolean value for {env_name}: {value!r}. Expected 'true', 'false', '1', or '0'."
    )


def parse_allowed_hosts(raw: str | None) -> list[str]:
    """Parse comma-separated allowed Host header patterns."""
    if raw is None or not raw.strip():
        return list(DEFAULT_ALLOWED_HOSTS)
    hosts = [entry.strip() for entry in raw.split(",") if entry.strip()]
    if not hosts:
        return list(DEFAULT_ALLOWED_HOSTS)
    return hosts


def parse_timeout(raw: str | None) -> float:
    """Parse and bound HCLOUD_TIMEOUT_SECONDS within [1.0, 120.0]."""
    if raw is None or not raw.strip():
        return DEFAULT_TIMEOUT_SECONDS
    try:
        timeout = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(
            f"Invalid HCLOUD_TIMEOUT_SECONDS value {raw!r}: must be a number."
        ) from exc
    if not (MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS):
        raise ConfigError(
            f"HCLOUD_TIMEOUT_SECONDS must be between {MIN_TIMEOUT_SECONDS} "
            f"and {MAX_TIMEOUT_SECONDS}, got {timeout}."
        )
    return timeout


def parse_port(raw: int | str | None) -> int:
    """Parse and validate a TCP port in [1, 65535]."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return DEFAULT_PORT
    try:
        port = int(raw)
    except ValueError as exc:
        raise ConfigError(f"Invalid port value {raw!r}: must be an integer.") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"Port must be between 1 and 65535, got {port}.")
    return port


@dataclass(frozen=True)
class ServerConfig:
    """Validated runtime configuration for the Hetzner Cloud MCP server."""

    hcloud_token: str
    transport: str = DEFAULT_TRANSPORT
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    read_only: bool = True
    mcp_auth_token: str | None = None
    allowed_hosts: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_HOSTS))
    hcloud_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS


def load_config(
    *,
    environ: Mapping[str, str] | None = None,
    transport_override: str | None = None,
    host_override: str | None = None,
    port_override: int | None = None,
) -> ServerConfig:
    """Load and validate server configuration from environment and CLI overrides."""
    env = os.environ if environ is None else environ

    raw_hcloud_token = env.get("HCLOUD_TOKEN")
    if not raw_hcloud_token or not raw_hcloud_token.strip():
        raise ConfigError("HCLOUD_TOKEN environment variable is required and cannot be empty.")
    hcloud_token = raw_hcloud_token.strip()

    raw_transport = (
        transport_override
        if transport_override is not None
        else env.get("MCP_TRANSPORT", DEFAULT_TRANSPORT)
    )
    transport = raw_transport.strip().lower()
    if transport not in VALID_TRANSPORTS:
        raise ConfigError(
            f"Invalid transport {raw_transport!r}. Supported transports: stdio, streamable-http."
        )

    raw_host = host_override if host_override is not None else env.get("MCP_HOST", DEFAULT_HOST)
    host = raw_host.strip()
    if not host:
        raise ConfigError("MCP_HOST cannot be empty.")

    port = parse_port(port_override if port_override is not None else env.get("MCP_PORT"))

    raw_read_only = env.get("HETZNER_MCP_READ_ONLY")
    read_only = (
        True
        if raw_read_only is None
        else parse_strict_bool(raw_read_only, env_name="HETZNER_MCP_READ_ONLY")
    )

    hcloud_timeout_seconds = parse_timeout(env.get("HCLOUD_TIMEOUT_SECONDS"))
    allowed_hosts = parse_allowed_hosts(env.get("MCP_ALLOWED_HOSTS"))

    raw_auth_token = env.get("MCP_AUTH_TOKEN")
    mcp_auth_token: str | None = None
    if raw_auth_token is not None and raw_auth_token != "":
        if any(ch.isspace() for ch in raw_auth_token) or not all(
            33 <= ord(ch) <= 126 for ch in raw_auth_token
        ):
            raise ConfigError(
                "MCP_AUTH_TOKEN must contain only printable ASCII characters with no whitespace."
            )
        mcp_auth_token = raw_auth_token

    if transport == "streamable-http":
        if not mcp_auth_token or len(mcp_auth_token) < MIN_AUTH_TOKEN_LENGTH:
            raise ConfigError(
                f"MCP_AUTH_TOKEN must be set and at least {MIN_AUTH_TOKEN_LENGTH} characters "
                "long when running with streamable-http transport."
            )

    return ServerConfig(
        hcloud_token=hcloud_token,
        transport=transport,
        host=host,
        port=port,
        read_only=read_only,
        mcp_auth_token=mcp_auth_token,
        allowed_hosts=allowed_hosts,
        hcloud_timeout_seconds=hcloud_timeout_seconds,
    )


class SecretRedactor:
    """Scrubs configured secrets and Bearer tokens from text."""

    def __init__(self, secrets: tuple[str, ...] = ()) -> None:
        self._secrets = tuple(s for s in secrets if s)

    def redact(self, text: str) -> str:
        """Return text with all configured secrets and Bearer tokens redacted."""
        result = _BEARER_PATTERN.sub("Bearer [REDACTED]", text)
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, "[REDACTED]")
        return result


class RedactingFilter(logging.Filter):
    """Logging filter that redacts secrets before records are emitted."""

    def __init__(self, redactor: SecretRedactor) -> None:
        super().__init__()
        self._redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        record.msg = self._redactor.redact(message)
        record.args = ()
        if record.exc_text:
            record.exc_text = self._redactor.redact(record.exc_text)
        return True


class RedactingFormatter(logging.Formatter):
    """Logging formatter that redacts secrets across message, exc_info, and stack_info."""

    def __init__(self, redactor: SecretRedactor, fmt: str | None = None) -> None:
        super().__init__(fmt)
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        return self._redactor.redact(super().format(record))


def configure_logging(redactor: SecretRedactor, level: int = logging.INFO) -> logging.Logger:
    """Configure stderr-only logging with secret redaction."""
    root = logging.getLogger()
    root.setLevel(level)

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(level)
    handler.setFormatter(
        RedactingFormatter(redactor, "%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    handler.addFilter(RedactingFilter(redactor))

    root.handlers.clear()
    root.addHandler(handler)

    return logging.getLogger("mcp_hetzner")
