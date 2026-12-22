"""Strict Pydantic v2 boundary input models for Hetzner Cloud MCP tools."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_RFC1123_NAME_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_LABEL_PREFIX_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$"
)
_LABEL_NAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$")
_PORT_RE = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?$")

ALLOWED_SSH_KEY_TYPES: frozenset[str] = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)

MAX_LABELS = 64
MAX_FIREWALL_CIDRS = 100
MAX_SSH_KEYS = 32
MAX_PUBLIC_KEY_LENGTH = 16384


def _reject_bool_int(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean value is not a valid integer ID.")
    return value


def _validate_positive_int(value: Any) -> int:
    _reject_bool_int(value)
    if not isinstance(value, int) or value <= 0:
        raise ValueError("Value must be a positive integer greater than 0.")
    return value


def _validate_labels(labels: dict[str, str] | None) -> dict[str, str] | None:
    if labels is None:
        return None
    if len(labels) > MAX_LABELS:
        raise ValueError(f"At most {MAX_LABELS} labels are allowed.")
    for key, val in labels.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise ValueError("Label keys and values must be strings.")
        if "/" in key:
            parts = key.split("/")
            if len(parts) != 2:
                raise ValueError(f"Invalid label key {key!r}: must contain at most one '/'.")
            prefix, name = parts
            if not prefix or len(prefix) > 253 or not _LABEL_PREFIX_RE.fullmatch(prefix):
                raise ValueError(f"Invalid label key prefix in {key!r}.")
        else:
            name = key
        if not name or len(name) > 63 or not _LABEL_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid label key name in {key!r}.")
        if val != "" and (len(val) > 63 or not _LABEL_NAME_RE.fullmatch(val)):
            raise ValueError(f"Invalid label value for key {key!r}.")
    return labels


def _validate_non_empty_name(value: str, *, max_length: int = 64) -> str:
    stripped = value.strip()
    if not stripped or len(stripped) > max_length:
        raise ValueError(f"Name must be between 1 and {max_length} characters.")
    return stripped


def _validate_identifier(value: str, *, field_name: str) -> str:
    if not (1 <= len(value) <= 64) or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(
            f"Invalid {field_name}: must be 1..64 characters matching ^[a-zA-Z0-9._-]+$."
        )
    return value


def _validate_cidrs(cidrs: list[str] | None, *, field_name: str) -> list[str] | None:
    if cidrs is None:
        return None
    if len(cidrs) > MAX_FIREWALL_CIDRS:
        raise ValueError(f"{field_name} may contain at most {MAX_FIREWALL_CIDRS} CIDR entries.")
    validated: list[str] = []
    for raw in cidrs:
        try:
            ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR {raw!r} in {field_name}.") from exc
        validated.append(raw)
    return validated


class StrictModel(BaseModel):
    """Base model forbidding unexpected extra fields at tool boundaries."""

    model_config = ConfigDict(extra="forbid")


PositiveId = Annotated[int, Field(gt=0)]


class CreateServerParams(StrictModel):
    name: str = Field(..., description="RFC 1123 server name (1..63 chars)")
    server_type: str = Field(..., description="Server type (e.g., cx22, cpx11)")
    image: str = Field(..., description="Image name (e.g., ubuntu-24.04, debian-12)")
    location: str | None = Field("nbg1", description="Location (e.g., nbg1, fsn1)")
    ssh_keys: list[int] = Field(
        ...,
        min_length=1,
        max_length=MAX_SSH_KEYS,
        description="Required non-empty list of positive SSH key IDs",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not (1 <= len(value) <= 63) or not _RFC1123_NAME_RE.fullmatch(value):
            raise ValueError("Server name must be a valid RFC 1123 name (1..63 characters).")
        return value

    @field_validator("server_type")
    @classmethod
    def validate_server_type(cls, value: str) -> str:
        return _validate_identifier(value, field_name="server_type")

    @field_validator("image")
    @classmethod
    def validate_image(cls, value: str) -> str:
        return _validate_identifier(value, field_name="image")

    @field_validator("location")
    @classmethod
    def validate_location(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_identifier(value, field_name="location")

    @field_validator("ssh_keys", mode="before")
    @classmethod
    def validate_ssh_keys(cls, value: Any) -> list[int]:
        if not isinstance(value, list):
            raise ValueError("ssh_keys must be a list of positive integer IDs.")
        deduped: list[int] = []
        seen: set[int] = set()
        for item in value:
            key_id = _validate_positive_int(item)
            if key_id not in seen:
                seen.add(key_id)
                deduped.append(key_id)
        if not deduped:
            raise ValueError("ssh_keys must contain at least one positive SSH key ID.")
        if len(deduped) > MAX_SSH_KEYS:
            raise ValueError(f"ssh_keys may contain at most {MAX_SSH_KEYS} unique IDs.")
        return deduped


class ServerIdParam(StrictModel):
    server_id: PositiveId = Field(..., description="The ID of the server")

    @field_validator("server_id", mode="before")
    @classmethod
    def check_server_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class FirewallIdParam(StrictModel):
    firewall_id: PositiveId = Field(..., description="The ID of the firewall")

    @field_validator("firewall_id", mode="before")
    @classmethod
    def check_firewall_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class FirewallRuleParam(StrictModel):
    direction: Literal["in", "out"] = Field(..., description="Direction of the rule (in or out)")
    protocol: Literal["tcp", "udp", "icmp", "esp", "gre"] = Field(
        ..., description="Protocol (tcp, udp, icmp, esp, or gre)"
    )
    source_ips: list[str] | None = Field(
        None, description="List of source IPs in CIDR notation (required for direction 'in')"
    )
    port: str | None = Field(
        None, description="Port or port range (e.g., '80' or '80-85'), only for tcp/udp"
    )
    destination_ips: list[str] | None = Field(
        None, description="List of destination IPs in CIDR notation (required for direction 'out')"
    )
    description: str | None = Field(
        None, max_length=255, description="Description of the rule (max 255 chars)"
    )

    @field_validator("source_ips")
    @classmethod
    def validate_source_ips(cls, value: list[str] | None) -> list[str] | None:
        return _validate_cidrs(value, field_name="source_ips")

    @field_validator("destination_ips")
    @classmethod
    def validate_destination_ips(cls, value: list[str] | None) -> list[str] | None:
        return _validate_cidrs(value, field_name="destination_ips")

    @model_validator(mode="after")
    def validate_rule_semantics(self) -> FirewallRuleParam:
        if self.direction == "in" and not self.source_ips:
            raise ValueError("source_ips must be non-empty when direction is 'in'.")
        if self.direction == "out" and not self.destination_ips:
            raise ValueError("destination_ips must be non-empty when direction is 'out'.")

        if self.port is not None:
            if self.protocol not in {"tcp", "udp"}:
                raise ValueError("port is only allowed for 'tcp' and 'udp' protocols.")
            match = _PORT_RE.fullmatch(self.port)
            if not match:
                raise ValueError("port must be a single port (1..65535) or range 'start-end'.")
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) is not None else start
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError("port bounds must satisfy 1 <= start <= end <= 65535.")

        return self


class FirewallResourceParam(StrictModel):
    type: Literal["server", "label_selector"] = Field(
        ..., description="Type of resource ('server' or 'label_selector')"
    )
    server_id: PositiveId | None = Field(
        None, description="Server ID (required when type is 'server')"
    )
    label_selector: str | None = Field(
        None,
        max_length=255,
        description="Label selector (required when type is 'label_selector')",
    )

    @field_validator("server_id", mode="before")
    @classmethod
    def check_server_id(cls, value: Any) -> int | None:
        if value is None:
            return None
        return _validate_positive_int(value)

    @model_validator(mode="after")
    def validate_resource_exclusivity(self) -> FirewallResourceParam:
        if self.type == "server":
            if self.server_id is None:
                raise ValueError("server_id is required when type is 'server'.")
            if self.label_selector is not None:
                raise ValueError("label_selector must not be set when type is 'server'.")
        elif self.type == "label_selector":
            if self.label_selector is None or not self.label_selector.strip():
                raise ValueError("Non-empty label_selector is required for 'label_selector'.")
            if self.server_id is not None:
                raise ValueError("server_id must not be set when type is 'label_selector'.")
            self.label_selector = self.label_selector.strip()
        return self


class CreateFirewallParams(StrictModel):
    name: str = Field(..., description="Name of the firewall (1..64 chars)")
    rules: list[FirewallRuleParam] | None = Field(None, description="List of firewall rules")
    resources: list[FirewallResourceParam] | None = Field(
        None, description="List of resources to apply the firewall to"
    )
    labels: dict[str, str] | None = Field(None, description="User-defined labels")

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _validate_non_empty_name(value, max_length=64)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_labels(value)


class UpdateFirewallParams(StrictModel):
    firewall_id: PositiveId = Field(..., description="The ID of the firewall")
    name: str | None = Field(None, description="New name for the firewall (1..64 chars)")
    labels: dict[str, str] | None = Field(None, description="User-defined labels")

    @field_validator("firewall_id", mode="before")
    @classmethod
    def check_firewall_id(cls, value: Any) -> int:
        return _validate_positive_int(value)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_non_empty_name(value, max_length=64)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_labels(value)


class SetFirewallRulesParams(StrictModel):
    firewall_id: PositiveId = Field(..., description="The ID of the firewall")
    rules: list[FirewallRuleParam] = Field(..., description="List of firewall rules")

    @field_validator("firewall_id", mode="before")
    @classmethod
    def check_firewall_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class FirewallResourcesParams(StrictModel):
    firewall_id: PositiveId = Field(..., description="The ID of the firewall")
    resources: list[FirewallResourceParam] = Field(
        ..., min_length=1, description="List of resources to apply/remove the firewall to/from"
    )

    @field_validator("firewall_id", mode="before")
    @classmethod
    def check_firewall_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class VolumeIdParam(StrictModel):
    volume_id: PositiveId = Field(..., description="The ID of the volume")

    @field_validator("volume_id", mode="before")
    @classmethod
    def check_volume_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class CreateVolumeParams(StrictModel):
    name: str = Field(..., description="Name of the volume (1..64 chars)")
    size: int = Field(..., ge=10, le=10240, description="Size in GB (10..10240)")
    location: str | None = Field(None, description="Location (e.g., nbg1, fsn1)")
    server: PositiveId | None = Field(None, description="Server ID to attach the volume to")
    automount: bool = Field(False, description="Auto-mount after attaching (requires server)")
    format: Literal["ext4", "xfs"] | None = Field(None, description="Filesystem format")
    labels: dict[str, str] | None = Field(None, description="User-defined labels")

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _validate_non_empty_name(value, max_length=64)

    @field_validator("size", mode="before")
    @classmethod
    def check_size(cls, value: Any) -> Any:
        return _reject_bool_int(value)

    @field_validator("location")
    @classmethod
    def validate_location(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_identifier(value, field_name="location")

    @field_validator("server", mode="before")
    @classmethod
    def check_server(cls, value: Any) -> int | None:
        if value is None:
            return None
        return _validate_positive_int(value)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_labels(value)

    @model_validator(mode="after")
    def validate_volume_placement(self) -> CreateVolumeParams:
        if self.location is None and self.server is None:
            raise ValueError("Either 'location' or 'server' must be specified.")
        if self.automount and self.server is None:
            raise ValueError("'server' is required when 'automount' is true.")
        return self


class AttachVolumeParams(StrictModel):
    volume_id: PositiveId = Field(..., description="The ID of the volume")
    server_id: PositiveId = Field(..., description="The ID of the server")
    automount: bool = Field(False, description="Auto-mount the volume after attaching it")

    @field_validator("volume_id", "server_id", mode="before")
    @classmethod
    def check_ids(cls, value: Any) -> int:
        return _validate_positive_int(value)


class ResizeVolumeParams(StrictModel):
    volume_id: PositiveId = Field(..., description="The ID of the volume")
    size: int = Field(..., ge=10, le=10240, description="New size in GB (10..10240)")

    @field_validator("volume_id", mode="before")
    @classmethod
    def check_volume_id(cls, value: Any) -> int:
        return _validate_positive_int(value)

    @field_validator("size", mode="before")
    @classmethod
    def check_size(cls, value: Any) -> Any:
        return _reject_bool_int(value)


class SSHKeyIdParam(StrictModel):
    ssh_key_id: PositiveId = Field(..., description="The ID of the SSH key")

    @field_validator("ssh_key_id", mode="before")
    @classmethod
    def check_ssh_key_id(cls, value: Any) -> int:
        return _validate_positive_int(value)


class CreateSSHKeyParams(StrictModel):
    name: str = Field(..., description="Name of the SSH key (1..64 chars)")
    public_key: str = Field(..., description="Single-line public key in OpenSSH format")
    labels: dict[str, str] | None = Field(None, description="User-defined labels")

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _validate_non_empty_name(value, max_length=64)

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value: str) -> str:
        if "\n" in value or "\r" in value:
            raise ValueError("public_key must be a single line.")
        stripped = value.strip()
        if not stripped or len(stripped) > MAX_PUBLIC_KEY_LENGTH:
            raise ValueError(
                f"public_key must be between 1 and {MAX_PUBLIC_KEY_LENGTH} characters."
            )
        parts = stripped.split()
        if len(parts) < 2:
            raise ValueError("public_key must include key type and base64 key material.")
        key_type, key_material = parts[0], parts[1]
        if key_type not in ALLOWED_SSH_KEY_TYPES:
            raise ValueError(f"Unsupported SSH public key type: {key_type!r}.")
        try:
            decoded = base64.b64decode(key_material, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("public_key contains invalid base64 key material.") from exc
        if not decoded:
            raise ValueError("public_key base64 key material cannot be empty.")
        return stripped

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_labels(value)


class UpdateSSHKeyParams(StrictModel):
    ssh_key_id: PositiveId = Field(..., description="The ID of the SSH key")
    name: str = Field(..., description="New name for the SSH key (1..64 chars)")
    labels: dict[str, str] | None = Field(None, description="User-defined labels")

    @field_validator("ssh_key_id", mode="before")
    @classmethod
    def check_ssh_key_id(cls, value: Any) -> int:
        return _validate_positive_int(value)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _validate_non_empty_name(value, max_length=64)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_labels(value)
