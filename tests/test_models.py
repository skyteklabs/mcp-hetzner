"""Tests for strict Pydantic v2 boundary input validation models."""

from __future__ import annotations

import base64

import pytest
from pydantic import ValidationError

from mcp_hetzner.models import (
    AttachVolumeParams,
    CreateFirewallParams,
    CreateServerParams,
    CreateSSHKeyParams,
    CreateVolumeParams,
    FirewallResourceParam,
    FirewallRuleParam,
    ResizeVolumeParams,
    ServerIdParam,
    UpdateSSHKeyParams,
)

VALID_ED25519_KEY = (
    "ssh-ed25519 "
    + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"A" * 32).decode("ascii")
    + " user@host"
)


def test_extra_fields_forbidden() -> None:
    with pytest.raises(ValidationError):
        ServerIdParam(server_id=1, unexpected="nope")  # type: ignore[call-arg]


@pytest.mark.parametrize("bad_id", [0, -1, True, False])
def test_positive_id_validation(bad_id: object) -> None:
    with pytest.raises(ValidationError):
        ServerIdParam(server_id=bad_id)  # type: ignore[arg-type]


def test_create_server_params_valid_and_deduplicates_ssh_keys() -> None:
    params = CreateServerParams(
        name="web-01.prod",
        server_type="cx22",
        image="ubuntu-24.04",
        location="fsn1",
        ssh_keys=[2, 1, 2],
    )
    assert params.ssh_keys == [2, 1]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "-bad-start", "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": [1]},
        {"name": "bad_under", "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": [1]},
        {"name": "a" * 64, "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": [1]},
        {"name": "web-1", "server_type": "cx22;rm", "image": "ubuntu-24.04", "ssh_keys": [1]},
        {"name": "web-1", "server_type": "cx22", "image": "ubuntu 24", "ssh_keys": [1]},
        {"name": "web-1", "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": []},
        {"name": "web-1", "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": [0]},
        {"name": "web-1", "server_type": "cx22", "image": "ubuntu-24.04", "ssh_keys": [True]},
        {
            "name": "web-1",
            "server_type": "cx22",
            "image": "ubuntu-24.04",
            "ssh_keys": list(range(1, 34)),
        },
    ],
)
def test_create_server_params_rejects_invalid(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        CreateServerParams(**kwargs)  # type: ignore[arg-type]


def test_firewall_rule_validation() -> None:
    rule = FirewallRuleParam(
        direction="in",
        protocol="tcp",
        port="80-443",
        source_ips=["0.0.0.0/0", "::/0"],
        description="HTTP/HTTPS",
    )
    assert rule.port == "80-443"

    out_rule = FirewallRuleParam(
        direction="out",
        protocol="icmp",
        destination_ips=["10.0.0.0/8"],
    )
    assert out_rule.port is None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"direction": "both", "protocol": "tcp", "source_ips": ["0.0.0.0/0"]},
        {"direction": "in", "protocol": "sctp", "source_ips": ["0.0.0.0/0"]},
        {"direction": "in", "protocol": "tcp", "source_ips": []},
        {"direction": "out", "protocol": "tcp", "source_ips": ["0.0.0.0/0"]},
        {"direction": "in", "protocol": "tcp", "source_ips": ["not-a-cidr"]},
        {"direction": "in", "protocol": "icmp", "source_ips": ["0.0.0.0/0"], "port": "80"},
        {"direction": "in", "protocol": "tcp", "source_ips": ["0.0.0.0/0"], "port": "0"},
        {"direction": "in", "protocol": "tcp", "source_ips": ["0.0.0.0/0"], "port": "65536"},
        {"direction": "in", "protocol": "tcp", "source_ips": ["0.0.0.0/0"], "port": "443-80"},
        {
            "direction": "in",
            "protocol": "tcp",
            "source_ips": [f"10.0.{i}.0/24" for i in range(101)],
        },
        {
            "direction": "in",
            "protocol": "tcp",
            "source_ips": ["0.0.0.0/0"],
            "description": "x" * 256,
        },
    ],
)
def test_firewall_rule_rejects_invalid(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FirewallRuleParam(**kwargs)  # type: ignore[arg-type]


def test_firewall_resource_exclusivity() -> None:
    res_server = FirewallResourceParam(type="server", server_id=42)
    assert res_server.server_id == 42

    res_label = FirewallResourceParam(type="label_selector", label_selector="env=prod")
    assert res_label.label_selector == "env=prod"

    with pytest.raises(ValidationError):
        FirewallResourceParam(type="server", server_id=42, label_selector="env=prod")
    with pytest.raises(ValidationError):
        FirewallResourceParam(type="server")
    with pytest.raises(ValidationError):
        FirewallResourceParam(type="label_selector", label_selector="   ")
    with pytest.raises(ValidationError):
        FirewallResourceParam(type="label_selector", label_selector="env=prod", server_id=1)


def test_labels_validation() -> None:
    fw = CreateFirewallParams(
        name="web-fw",
        labels={"env": "prod", "skyteklabs.io/component": "edge", "empty-ok": ""},
    )
    assert fw.labels is not None

    too_many = {f"k{i}": "v" for i in range(65)}
    with pytest.raises(ValidationError):
        CreateFirewallParams(name="web-fw", labels=too_many)

    with pytest.raises(ValidationError):
        CreateFirewallParams(name="web-fw", labels={"bad key": "v"})

    with pytest.raises(ValidationError):
        CreateFirewallParams(name="web-fw", labels={"a/b/c": "v"})

    with pytest.raises(ValidationError):
        CreateFirewallParams(name="web-fw", labels={"env": "bad value!"})


def test_volume_params_validation() -> None:
    vol = CreateVolumeParams(name="data-vol", size=20, location="nbg1", format="ext4")
    assert vol.size == 20

    attached = CreateVolumeParams(name="data-vol", size=20, server=12, automount=True, format="xfs")
    assert attached.automount is True

    with pytest.raises(ValidationError):
        CreateVolumeParams(name="data-vol", size=9, location="nbg1")
    with pytest.raises(ValidationError):
        CreateVolumeParams(name="data-vol", size=10241, location="nbg1")
    with pytest.raises(ValidationError):
        CreateVolumeParams(name="data-vol", size=20, location="nbg1", format="ntfs")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        CreateVolumeParams(name="data-vol", size=20)
    with pytest.raises(ValidationError):
        CreateVolumeParams(name="data-vol", size=20, location="nbg1", automount=True)

    with pytest.raises(ValidationError):
        ResizeVolumeParams(volume_id=1, size=5)
    with pytest.raises(ValidationError):
        AttachVolumeParams(volume_id=0, server_id=1)


def test_ssh_key_params_validation() -> None:
    key = CreateSSHKeyParams(name="deploy-key", public_key=VALID_ED25519_KEY)
    assert key.public_key == VALID_ED25519_KEY

    with pytest.raises(ValidationError):
        CreateSSHKeyParams(name="k", public_key=VALID_ED25519_KEY + "\nextra-line")
    with pytest.raises(ValidationError):
        CreateSSHKeyParams(name="k", public_key="ssh-dss AAAAB3NzaC1kc3M= user@host")
    with pytest.raises(ValidationError):
        CreateSSHKeyParams(name="k", public_key="ssh-ed25519 !!!not-base64!!!")
    with pytest.raises(ValidationError):
        CreateSSHKeyParams(name="k", public_key="ssh-ed25519")
    with pytest.raises(ValidationError):
        UpdateSSHKeyParams(ssh_key_id=0, name="new-name")
