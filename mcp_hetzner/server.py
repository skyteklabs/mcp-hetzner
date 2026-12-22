#!/usr/bin/env python
"""Hardened Hetzner Cloud MCP Server."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from typing import Any

import dotenv
import uvicorn
from hcloud import APIException, Client
from hcloud.firewalls.domain import (
    Firewall,
    FirewallResource,
    FirewallResourceLabelSelector,
    FirewallRule,
)
from hcloud.servers.domain import Server
from hcloud.ssh_keys.domain import SSHKey
from hcloud.volumes.domain import Volume
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError

from mcp_hetzner import __version__
from mcp_hetzner.auth import ASGIApp, BearerAuthHealthMiddleware
from mcp_hetzner.config import (
    ConfigError,
    SecretRedactor,
    ServerConfig,
    configure_logging,
    load_config,
)
from mcp_hetzner.models import (
    AttachVolumeParams,
    CreateFirewallParams,
    CreateServerParams,
    CreateSSHKeyParams,
    CreateVolumeParams,
    FirewallIdParam,
    FirewallResourceParam,
    FirewallResourcesParams,
    FirewallRuleParam,
    ResizeVolumeParams,
    ServerIdParam,
    SetFirewallRulesParams,
    SSHKeyIdParam,
    UpdateFirewallParams,
    UpdateSSHKeyParams,
    VolumeIdParam,
)

logger = logging.getLogger("mcp_hetzner.server")


def _action_to_dict(action: Any) -> dict[str, Any] | None:
    if not action:
        return None
    return {
        "id": action.id,
        "status": action.status,
        "command": action.command,
        "progress": action.progress,
        "error": action.error,
        "started": action.started.isoformat() if action.started else None,
        "finished": action.finished.isoformat() if action.finished else None,
    }


def server_to_dict(server: Server) -> dict[str, Any]:
    """Convert a Server object to a dictionary with relevant information."""
    return {
        "id": server.id,
        "name": server.name,
        "status": server.status,
        "created": server.created.isoformat() if server.created else None,
        "server_type": server.server_type.name if server.server_type else None,
        "image": server.image.name if server.image else None,
        "datacenter": server.datacenter.name if server.datacenter else None,
        "location": (
            server.datacenter.location.name
            if server.datacenter and server.datacenter.location
            else None
        ),
        "public_net": {
            "ipv4": (
                server.public_net.ipv4.ip if server.public_net and server.public_net.ipv4 else None
            ),
            "ipv6": (
                server.public_net.ipv6.ip if server.public_net and server.public_net.ipv6 else None
            ),
        },
        "included_traffic": server.included_traffic,
        "outgoing_traffic": server.outgoing_traffic,
        "ingoing_traffic": server.ingoing_traffic,
        "backup_window": server.backup_window,
        "rescue_enabled": server.rescue_enabled,
        "locked": server.locked,
        "protection": {
            "delete": server.protection["delete"] if server.protection else False,
            "rebuild": server.protection["rebuild"] if server.protection else False,
        },
        "labels": server.labels,
        "volumes": [volume.id for volume in server.volumes] if server.volumes else [],
    }


def volume_to_dict(volume: Volume) -> dict[str, Any]:
    """Convert a Volume object to a dictionary with relevant information."""
    return {
        "id": volume.id,
        "name": volume.name,
        "size": volume.size,
        "location": volume.location.name if volume.location else None,
        "server": volume.server.id if volume.server else None,
        "linux_device": volume.linux_device,
        "protection": {
            "delete": volume.protection["delete"] if volume.protection else False,
        },
        "labels": volume.labels,
        "format": volume.format,
        "created": volume.created.isoformat() if volume.created else None,
        "status": volume.status,
    }


def ssh_key_to_dict(ssh_key: SSHKey) -> dict[str, Any]:
    """Convert an SSHKey object to a dictionary with relevant information."""
    return {
        "id": ssh_key.id,
        "name": ssh_key.name,
        "fingerprint": ssh_key.fingerprint,
        "public_key": ssh_key.public_key,
        "labels": ssh_key.labels,
        "created": ssh_key.created.isoformat() if ssh_key.created else None,
    }


def firewall_to_dict(firewall: Firewall) -> dict[str, Any]:
    """Convert a Firewall object to a dictionary with relevant information."""
    rules: list[dict[str, Any]] = []
    if firewall.rules:
        for rule in firewall.rules:
            rule_dict: dict[str, Any] = {
                "direction": rule.direction,
                "protocol": rule.protocol,
                "source_ips": rule.source_ips,
            }
            if rule.port:
                rule_dict["port"] = rule.port
            if rule.destination_ips:
                rule_dict["destination_ips"] = rule.destination_ips
            if rule.description:
                rule_dict["description"] = rule.description
            rules.append(rule_dict)

    applied_to: list[dict[str, Any]] = []
    if firewall.applied_to:
        for resource in firewall.applied_to:
            resource_dict: dict[str, Any] = {"type": resource.type}
            if resource.server:
                resource_dict["server"] = {
                    "id": resource.server.id,
                    "name": resource.server.name,
                }
            if resource.label_selector:
                resource_dict["label_selector"] = {"selector": resource.label_selector.selector}
            if getattr(resource, "applied_to_resources", None):
                applied_resources: list[dict[str, Any]] = []
                for applied_resource in resource.applied_to_resources:
                    applied_resource_dict: dict[str, Any] = {"type": applied_resource.type}
                    if applied_resource.server:
                        applied_resource_dict["server"] = {
                            "id": applied_resource.server.id,
                            "name": applied_resource.server.name,
                        }
                    applied_resources.append(applied_resource_dict)
                resource_dict["applied_to_resources"] = applied_resources
            applied_to.append(resource_dict)

    return {
        "id": firewall.id,
        "name": firewall.name,
        "rules": rules,
        "applied_to": applied_to,
        "labels": firewall.labels,
        "created": firewall.created.isoformat() if firewall.created else None,
    }


def sanitize_error(
    exc: Exception,
    operation: str,
    *,
    redactor: SecretRedactor | None = None,
) -> dict[str, str]:
    """Map exceptions to safe, redacted tool error responses and log details to stderr."""
    scrub = redactor.redact if redactor is not None else (lambda s: s)

    if isinstance(exc, APIException):
        safe_message = scrub(str(exc.message))
        logger.warning(
            "Hetzner API error during %s (code=%s): %s",
            operation,
            exc.code,
            safe_message,
        )
        return {"error": f"{operation} failed: {safe_message} (code: {exc.code})"}

    if isinstance(exc, (ValueError, ValidationError)):
        safe_message = scrub(str(exc))
        logger.warning("Validation error during %s: %s", operation, safe_message)
        return {"error": f"{operation} failed: {safe_message}"}

    logger.error(
        "Unexpected %s during %s: %s",
        type(exc).__name__,
        operation,
        scrub(str(exc)),
    )
    return {"error": f"{operation} failed due to an internal error"}


def _build_firewall_rules(rule_params: Sequence[FirewallRuleParam]) -> list[FirewallRule]:
    return [
        FirewallRule(
            direction=rule_param.direction,
            protocol=rule_param.protocol,
            source_ips=rule_param.source_ips,
            port=rule_param.port,
            destination_ips=rule_param.destination_ips,
            description=rule_param.description,
        )
        for rule_param in rule_params
    ]


def _build_firewall_resources(
    client: Any,
    resource_params: Sequence[FirewallResourceParam],
) -> tuple[list[FirewallResource] | None, dict[str, str] | None]:
    resources: list[FirewallResource] = []
    for resource_param in resource_params:
        if resource_param.type == "server":
            if resource_param.server_id is None:
                return None, {"error": "Server ID is required when resource type is 'server'"}
            server = client.servers.get_by_id(resource_param.server_id)
            if not server:
                return None, {"error": f"Server with ID {resource_param.server_id} not found"}
            resources.append(FirewallResource(type="server", server=server))
        elif resource_param.type == "label_selector":
            if not resource_param.label_selector:
                return None, {
                    "error": "Label selector is required when resource type is 'label_selector'"
                }
            selector = FirewallResourceLabelSelector(selector=resource_param.label_selector)
            resources.append(FirewallResource(type="label_selector", label_selector=selector))
    return resources, None


def create_app(config: ServerConfig, client: Any | None = None) -> MCPServer:
    """Create and configure an MCPServer instance with explicit dependencies."""
    secrets = tuple(s for s in (config.hcloud_token, config.mcp_auth_token) if s)
    redactor = SecretRedactor(secrets=secrets)

    hcloud_client = (
        client
        if client is not None
        else Client(
            token=config.hcloud_token,
            timeout=config.hcloud_timeout_seconds,
        )
    )

    mcp = MCPServer("Hetzner Cloud", version=__version__)

    # ------------------------------------------------------------------
    # Read-only tools (11) - registered unconditionally
    # ------------------------------------------------------------------

    @mcp.tool()
    def list_servers() -> dict[str, Any]:
        """List all servers in your Hetzner Cloud account."""
        try:
            servers = hcloud_client.servers.get_all()
            return {"servers": [server_to_dict(server) for server in servers]}
        except Exception as exc:
            return sanitize_error(exc, "list_servers", redactor=redactor)

    @mcp.tool()
    def get_server(params: ServerIdParam) -> dict[str, Any]:
        """Get details about a specific server by ID."""
        try:
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            return {"server": server_to_dict(server)}
        except Exception as exc:
            return sanitize_error(exc, "get_server", redactor=redactor)

    @mcp.tool()
    def list_images() -> dict[str, Any]:
        """List available OS images."""
        try:
            images = hcloud_client.images.get_all()
            return {
                "images": [
                    {
                        "id": image.id,
                        "name": image.name,
                        "description": image.description,
                        "type": image.type,
                        "status": image.status,
                        "os_flavor": image.os_flavor,
                        "os_version": image.os_version,
                        "architecture": image.architecture,
                        "size_gb": image.disk_size,
                        "created": image.created.isoformat() if image.created else None,
                    }
                    for image in images
                ]
            }
        except Exception as exc:
            return sanitize_error(exc, "list_images", redactor=redactor)

    @mcp.tool()
    def list_server_types() -> dict[str, Any]:
        """List available server types."""
        try:
            server_types = hcloud_client.server_types.get_all()
            result: list[dict[str, Any]] = []
            for st in server_types:
                server_type_info: dict[str, Any] = {
                    "id": st.id,
                    "name": st.name,
                    "description": st.description,
                    "cores": st.cores,
                    "memory_gb": st.memory,
                    "disk_gb": st.disk,
                    "storage_type": st.storage_type,
                    "cpu_type": st.cpu_type,
                    "prices": [],
                }
                if getattr(st, "prices", None):
                    price_list: list[dict[str, Any]] = []
                    for price in st.prices:
                        price_data: dict[str, Any] = {}
                        if hasattr(price, "price_hourly"):
                            price_data["price_hourly"] = price.price_hourly
                        if hasattr(price, "price_monthly"):
                            price_data["price_monthly"] = price.price_monthly
                        location = getattr(price, "location", None)
                        if location is not None and hasattr(location, "name"):
                            price_data["location"] = location.name
                        price_list.append(price_data)
                    server_type_info["prices"] = price_list
                result.append(server_type_info)
            return {"server_types": result}
        except Exception as exc:
            return sanitize_error(exc, "list_server_types", redactor=redactor)

    @mcp.tool()
    def list_locations() -> dict[str, Any]:
        """List available datacenter locations."""
        try:
            locations = hcloud_client.locations.get_all()
            return {
                "locations": [
                    {
                        "id": location.id,
                        "name": location.name,
                        "description": location.description,
                        "country": location.country,
                        "city": location.city,
                        "latitude": location.latitude,
                        "longitude": location.longitude,
                        "network_zone": location.network_zone,
                    }
                    for location in locations
                ]
            }
        except Exception as exc:
            return sanitize_error(exc, "list_locations", redactor=redactor)

    @mcp.tool()
    def list_firewalls() -> dict[str, Any]:
        """List all firewalls in your Hetzner Cloud account."""
        try:
            firewalls = hcloud_client.firewalls.get_all()
            return {"firewalls": [firewall_to_dict(fw) for fw in firewalls]}
        except Exception as exc:
            return sanitize_error(exc, "list_firewalls", redactor=redactor)

    @mcp.tool()
    def get_firewall(params: FirewallIdParam) -> dict[str, Any]:
        """Get details about a specific firewall by ID."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            return {"firewall": firewall_to_dict(firewall)}
        except Exception as exc:
            return sanitize_error(exc, "get_firewall", redactor=redactor)

    @mcp.tool()
    def list_volumes() -> dict[str, Any]:
        """List all volumes in your Hetzner Cloud account."""
        try:
            volumes = hcloud_client.volumes.get_all()
            return {"volumes": [volume_to_dict(volume) for volume in volumes]}
        except Exception as exc:
            return sanitize_error(exc, "list_volumes", redactor=redactor)

    @mcp.tool()
    def get_volume(params: VolumeIdParam) -> dict[str, Any]:
        """Get details about a specific volume by ID."""
        try:
            volume = hcloud_client.volumes.get_by_id(params.volume_id)
            if not volume:
                return {"error": f"Volume with ID {params.volume_id} not found"}
            return {"volume": volume_to_dict(volume)}
        except Exception as exc:
            return sanitize_error(exc, "get_volume", redactor=redactor)

    @mcp.tool()
    def list_ssh_keys() -> dict[str, Any]:
        """List all SSH keys in your Hetzner Cloud account."""
        try:
            ssh_keys = hcloud_client.ssh_keys.get_all()
            return {"ssh_keys": [ssh_key_to_dict(key) for key in ssh_keys]}
        except Exception as exc:
            return sanitize_error(exc, "list_ssh_keys", redactor=redactor)

    @mcp.tool()
    def get_ssh_key(params: SSHKeyIdParam) -> dict[str, Any]:
        """Get details about a specific SSH key by ID."""
        try:
            ssh_key = hcloud_client.ssh_keys.get_by_id(params.ssh_key_id)
            if not ssh_key:
                return {"error": f"SSH key with ID {params.ssh_key_id} not found"}
            return {"ssh_key": ssh_key_to_dict(ssh_key)}
        except Exception as exc:
            return sanitize_error(exc, "get_ssh_key", redactor=redactor)

    if config.read_only:
        return mcp

    # ------------------------------------------------------------------
    # Mutating/destructive tools (19) - registered only when read_only=False
    # ------------------------------------------------------------------

    @mcp.tool()
    def create_server(params: CreateServerParams) -> dict[str, Any]:
        """Create a new server with required SSH keys (never returns root passwords)."""
        try:
            server_type_obj = hcloud_client.server_types.get_by_name(params.server_type)
            if server_type_obj is None:
                return {"error": f"Server type '{params.server_type}' not found"}

            image_obj = hcloud_client.images.get_by_name(params.image)
            if image_obj is None:
                return {"error": f"Image '{params.image}' not found"}

            location_obj = None
            if params.location is not None:
                location_obj = hcloud_client.locations.get_by_name(params.location)
                if location_obj is None:
                    return {"error": f"Location '{params.location}' not found"}

            resolved_keys = []
            missing_key_ids: list[int] = []
            for key_id in params.ssh_keys:
                key_obj = hcloud_client.ssh_keys.get_by_id(key_id)
                if key_obj is None:
                    missing_key_ids.append(key_id)
                else:
                    resolved_keys.append(key_obj)

            if missing_key_ids:
                return {"error": f"SSH key IDs not found: {missing_key_ids}"}

            response = hcloud_client.servers.create(
                name=params.name,
                server_type=server_type_obj,
                image=image_obj,
                location=location_obj,
                ssh_keys=resolved_keys,
            )
            return {
                "server": server_to_dict(response.server),
                "action": _action_to_dict(response.action),
            }
        except Exception as exc:
            return sanitize_error(exc, "create_server", redactor=redactor)

    @mcp.tool()
    def delete_server(params: ServerIdParam) -> dict[str, Any]:
        """Permanently delete a server by ID."""
        try:
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            action = hcloud_client.servers.delete(server)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "delete_server", redactor=redactor)

    @mcp.tool()
    def power_on(params: ServerIdParam) -> dict[str, Any]:
        """Power on a server by ID."""
        try:
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            action = hcloud_client.servers.power_on(server)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "power_on", redactor=redactor)

    @mcp.tool()
    def power_off(params: ServerIdParam) -> dict[str, Any]:
        """Power off a server by ID."""
        try:
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            action = hcloud_client.servers.power_off(server)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "power_off", redactor=redactor)

    @mcp.tool()
    def reboot(params: ServerIdParam) -> dict[str, Any]:
        """Perform a soft reboot of a server by ID."""
        try:
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            action = hcloud_client.servers.reboot(server)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "reboot", redactor=redactor)

    @mcp.tool()
    def create_firewall(params: CreateFirewallParams) -> dict[str, Any]:
        """Create a new firewall."""
        try:
            rules = _build_firewall_rules(params.rules) if params.rules is not None else None
            resources = None
            if params.resources is not None:
                resources, err = _build_firewall_resources(hcloud_client, params.resources)
                if err is not None:
                    return err

            response = hcloud_client.firewalls.create(
                name=params.name,
                rules=rules,
                labels=params.labels,
                resources=resources,
            )
            return {
                "firewall": firewall_to_dict(response.firewall),
                "actions": (
                    [_action_to_dict(a) for a in response.actions] if response.actions else None
                ),
            }
        except Exception as exc:
            return sanitize_error(exc, "create_firewall", redactor=redactor)

    @mcp.tool()
    def update_firewall(params: UpdateFirewallParams) -> dict[str, Any]:
        """Update the name or labels of an existing firewall."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            updated = hcloud_client.firewalls.update(
                firewall=firewall,
                name=params.name,
                labels=params.labels,
            )
            return {"firewall": firewall_to_dict(updated)}
        except Exception as exc:
            return sanitize_error(exc, "update_firewall", redactor=redactor)

    @mcp.tool()
    def delete_firewall(params: FirewallIdParam) -> dict[str, Any]:
        """Permanently delete a firewall by ID."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            success = hcloud_client.firewalls.delete(firewall)
            return {"success": success}
        except Exception as exc:
            return sanitize_error(exc, "delete_firewall", redactor=redactor)

    @mcp.tool()
    def set_firewall_rules(params: SetFirewallRulesParams) -> dict[str, Any]:
        """Overwrite the rules of an existing firewall."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            rules = _build_firewall_rules(params.rules)
            actions = hcloud_client.firewalls.set_rules(firewall, rules)
            return {
                "success": True,
                "actions": [_action_to_dict(a) for a in actions] if actions else None,
            }
        except Exception as exc:
            return sanitize_error(exc, "set_firewall_rules", redactor=redactor)

    @mcp.tool()
    def apply_firewall_to_resources(params: FirewallResourcesParams) -> dict[str, Any]:
        """Apply a firewall to servers or label selectors."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            resources, err = _build_firewall_resources(hcloud_client, params.resources)
            if err is not None:
                return err
            actions = hcloud_client.firewalls.apply_to_resources(firewall, resources)
            return {
                "success": True,
                "actions": [_action_to_dict(a) for a in actions] if actions else None,
            }
        except Exception as exc:
            return sanitize_error(exc, "apply_firewall_to_resources", redactor=redactor)

    @mcp.tool()
    def remove_firewall_from_resources(params: FirewallResourcesParams) -> dict[str, Any]:
        """Remove a firewall from servers or label selectors."""
        try:
            firewall = hcloud_client.firewalls.get_by_id(params.firewall_id)
            if not firewall:
                return {"error": f"Firewall with ID {params.firewall_id} not found"}
            resources, err = _build_firewall_resources(hcloud_client, params.resources)
            if err is not None:
                return err
            actions = hcloud_client.firewalls.remove_from_resources(firewall, resources)
            return {
                "success": True,
                "actions": [_action_to_dict(a) for a in actions] if actions else None,
            }
        except Exception as exc:
            return sanitize_error(exc, "remove_firewall_from_resources", redactor=redactor)

    @mcp.tool()
    def create_volume(params: CreateVolumeParams) -> dict[str, Any]:
        """Create a new volume."""
        try:
            location = None
            if params.location:
                location = hcloud_client.locations.get_by_name(params.location)
                if not location:
                    return {"error": f"Location '{params.location}' not found"}

            server = None
            if params.server:
                server = hcloud_client.servers.get_by_id(params.server)
                if not server:
                    return {"error": f"Server with ID {params.server} not found"}

            response = hcloud_client.volumes.create(
                name=params.name,
                size=params.size,
                location=location,
                server=server,
                automount=params.automount,
                format=params.format,
                labels=params.labels,
            )
            return {
                "volume": volume_to_dict(response.volume),
                "action": _action_to_dict(response.action),
                "next_actions": (
                    [_action_to_dict(a) for a in response.next_actions]
                    if response.next_actions
                    else None
                ),
            }
        except Exception as exc:
            return sanitize_error(exc, "create_volume", redactor=redactor)

    @mcp.tool()
    def delete_volume(params: VolumeIdParam) -> dict[str, Any]:
        """Permanently delete a volume by ID."""
        try:
            volume = hcloud_client.volumes.get_by_id(params.volume_id)
            if not volume:
                return {"error": f"Volume with ID {params.volume_id} not found"}
            success = hcloud_client.volumes.delete(volume)
            return {"success": success}
        except Exception as exc:
            return sanitize_error(exc, "delete_volume", redactor=redactor)

    @mcp.tool()
    def attach_volume(params: AttachVolumeParams) -> dict[str, Any]:
        """Attach a volume to a server."""
        try:
            volume = hcloud_client.volumes.get_by_id(params.volume_id)
            if not volume:
                return {"error": f"Volume with ID {params.volume_id} not found"}
            server = hcloud_client.servers.get_by_id(params.server_id)
            if not server:
                return {"error": f"Server with ID {params.server_id} not found"}
            action = hcloud_client.volumes.attach(volume, server, params.automount)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "attach_volume", redactor=redactor)

    @mcp.tool()
    def detach_volume(params: VolumeIdParam) -> dict[str, Any]:
        """Detach a volume from its attached server."""
        try:
            volume = hcloud_client.volumes.get_by_id(params.volume_id)
            if not volume:
                return {"error": f"Volume with ID {params.volume_id} not found"}
            if not volume.server:
                return {"error": f"Volume with ID {params.volume_id} is not attached to any server"}
            action = hcloud_client.volumes.detach(volume)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "detach_volume", redactor=redactor)

    @mcp.tool()
    def resize_volume(params: ResizeVolumeParams) -> dict[str, Any]:
        """Increase the size of a volume."""
        try:
            volume = hcloud_client.volumes.get_by_id(params.volume_id)
            if not volume:
                return {"error": f"Volume with ID {params.volume_id} not found"}
            if params.size <= volume.size:
                return {
                    "error": (
                        f"New size ({params.size} GB) must be greater than "
                        f"current size ({volume.size} GB)"
                    )
                }
            action = hcloud_client.volumes.resize(volume, params.size)
            return {"success": True, "action": _action_to_dict(action)}
        except Exception as exc:
            return sanitize_error(exc, "resize_volume", redactor=redactor)

    @mcp.tool()
    def create_ssh_key(params: CreateSSHKeyParams) -> dict[str, Any]:
        """Create a new SSH key."""
        try:
            ssh_key = hcloud_client.ssh_keys.create(
                name=params.name,
                public_key=params.public_key,
                labels=params.labels,
            )
            return {"ssh_key": ssh_key_to_dict(ssh_key)}
        except Exception as exc:
            return sanitize_error(exc, "create_ssh_key", redactor=redactor)

    @mcp.tool()
    def update_ssh_key(params: UpdateSSHKeyParams) -> dict[str, Any]:
        """Update the name or labels of an existing SSH key."""
        try:
            ssh_key = hcloud_client.ssh_keys.get_by_id(params.ssh_key_id)
            if not ssh_key:
                return {"error": f"SSH key with ID {params.ssh_key_id} not found"}
            updated = hcloud_client.ssh_keys.update(
                ssh_key=ssh_key,
                name=params.name,
                labels=params.labels,
            )
            return {"ssh_key": ssh_key_to_dict(updated)}
        except Exception as exc:
            return sanitize_error(exc, "update_ssh_key", redactor=redactor)

    @mcp.tool()
    def delete_ssh_key(params: SSHKeyIdParam) -> dict[str, Any]:
        """Permanently delete an SSH key by ID."""
        try:
            ssh_key = hcloud_client.ssh_keys.get_by_id(params.ssh_key_id)
            if not ssh_key:
                return {"error": f"SSH key with ID {params.ssh_key_id} not found"}
            success = hcloud_client.ssh_keys.delete(ssh_key)
            return {"success": success}
        except Exception as exc:
            return sanitize_error(exc, "delete_ssh_key", redactor=redactor)

    return mcp


def create_http_app(config: ServerConfig, client: Any | None = None) -> ASGIApp:
    """Build the hardened Streamable HTTP ASGI application with Bearer auth and /healthz."""
    if not config.mcp_auth_token:
        raise ConfigError("MCP_AUTH_TOKEN is required to create the HTTP application.")

    mcp = create_app(config, client=client)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(config.allowed_hosts),
    )
    inner_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=transport_security,
        host=config.host,
    )
    return BearerAuthHealthMiddleware(inner_app, auth_token=config.mcp_auth_token)


def start_server(config: ServerConfig) -> None:
    """Start the MCP server using the configured transport."""
    secrets = tuple(s for s in (config.hcloud_token, config.mcp_auth_token) if s)
    redactor = SecretRedactor(secrets=secrets)
    configure_logging(redactor)

    logger.info(
        "Starting Hetzner Cloud MCP server v%s (transport=%s, read_only=%s)",
        __version__,
        config.transport,
        config.read_only,
    )

    if config.transport == "stdio":
        mcp = create_app(config)
        mcp.run(transport="stdio")
        return

    http_app = create_http_app(config)
    logger.info("Listening on http://%s:%d/mcp (health: /healthz)", config.host, config.port)
    uvicorn.run(
        http_app,
        host=config.host,
        port=config.port,
        log_config=None,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(description="Hetzner Cloud MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=None,
        help="Transport to use (stdio or streamable-http; overrides MCP_TRANSPORT)",
    )
    parser.add_argument(
        "--host",
        type=str,
        default=None,
        help="Host to bind in streamable-http mode (overrides MCP_HOST, default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port to bind in streamable-http mode (overrides MCP_PORT, default: 8080)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Entry point for the mcp-hetzner CLI."""
    dotenv.load_dotenv(override=False)
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(
            transport_override=args.transport,
            host_override=args.host,
            port_override=args.port,
        )
    except ConfigError as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        sys.exit(1)

    start_server(config)


if __name__ == "__main__":
    main()
