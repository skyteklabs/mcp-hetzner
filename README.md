# Hetzner Cloud MCP Server

A hardened Model Context Protocol (MCP) server for the Hetzner Cloud API, maintained by Skytek Labs (forked from `dkruyt/mcp-hetzner`).

## Security Defaults

- **Read-only by default**: `HETZNER_MCP_READ_ONLY` defaults to `true`, exposing only the 11 read-only inspection tools. Set `HETZNER_MCP_READ_ONLY=false` explicitly to enable the 19 mutating tools.
- **Fail-closed Streamable HTTP auth**: In `streamable-http` mode, the server refuses to start unless `MCP_AUTH_TOKEN` is set to at least 32 non-whitespace characters. All routes except `GET /healthz` require `Authorization: Bearer <MCP_AUTH_TOKEN>` verified in constant time.
- **DNS rebinding protection**: Host header validation is enabled by default for `127.0.0.1:*`, `localhost:*`, and `[::1]:*` (configurable via `MCP_ALLOWED_HOSTS`).
- **No root passwords in tool output**: `create_server` requires at least one valid, existing SSH key ID and never returns `root_password`.
- **Strict boundary validation**: All tool input models use Pydantic v2 with `extra="forbid"`, strict ID bounds, RFC 1123 server names, CIDR and port validation, and OpenSSH public key checks.
- **Redacted stderr logging**: All logs go to `stderr` with `HCLOUD_TOKEN`, `MCP_AUTH_TOKEN`, and `Bearer <token>` patterns scrubbed. `stdout` is reserved strictly for MCP `stdio` JSON-RPC traffic.
- **Hardened container**: Multi-stage Alpine runtime image running as non-root UID/GID `10001`, compatible with `--read-only`, `--cap-drop=ALL`, and `--security-opt=no-new-privileges:true`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `HCLOUD_TOKEN` | (required) | Hetzner Cloud API token |
| `HETZNER_MCP_READ_ONLY` | `true` | Strict boolean (`true`/`1` or `false`/`0`). Registers mutating tools only when `false`. |
| `MCP_TRANSPORT` | `stdio` | Transport mode: `stdio` or `streamable-http` (`--transport` overrides) |
| `MCP_HOST` | `127.0.0.1` | Bind address in `streamable-http` mode (`--host` overrides) |
| `MCP_PORT` | `8080` | Bind port in `streamable-http` mode (`--port` overrides) |
| `MCP_AUTH_TOKEN` | (required for HTTP) | Bearer token for `streamable-http` mode (minimum 32 characters) |
| `MCP_ALLOWED_HOSTS` | `127.0.0.1:*,localhost:*,[::1]:*` | Comma-separated allowed `Host` header patterns |
| `HCLOUD_TIMEOUT_SECONDS` | `30.0` | Hetzner Cloud API request timeout (`1.0` to `120.0`) |

## Running with Docker

### Stdio mode (default, read-only)

```bash
docker run --rm -i \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -e HCLOUD_TOKEN="$HCLOUD_TOKEN" \
  docker.io/skyteklabs/hetzner-mcp:0.2.0
```

### Streamable HTTP mode

```bash
docker run --rm \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -e HCLOUD_TOKEN="$HCLOUD_TOKEN" \
  -e MCP_TRANSPORT=streamable-http \
  -e MCP_HOST=0.0.0.0 \
  -e MCP_PORT=8080 \
  -e MCP_AUTH_TOKEN="$MCP_AUTH_TOKEN" \
  -e MCP_ALLOWED_HOSTS="127.0.0.1:*,localhost:*" \
  docker.io/skyteklabs/hetzner-mcp:0.2.0
```

The MCP endpoint is served at `/mcp` and requires `Authorization: Bearer <MCP_AUTH_TOKEN>`.

### HTTP Healthcheck

The container sets `HEALTHCHECK NONE` by default because `stdio` mode does not listen on a socket. When running in `streamable-http` mode, probe the unauthenticated `GET /healthz` endpoint (returns `200 OK` with `{"status": "ok"}`), for example in Docker Compose:

```yaml
healthcheck:
  test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]
  interval: 30s
  timeout: 5s
  retries: 3
```

## Available Tools

### Read-Only Tools (11, always enabled)

- `list_servers`, `get_server`
- `list_images`, `list_server_types`, `list_locations`
- `list_firewalls`, `get_firewall`
- `list_volumes`, `get_volume`
- `list_ssh_keys`, `get_ssh_key`

### Mutating Tools (19, enabled only when `HETZNER_MCP_READ_ONLY=false`)

- Servers: `create_server`, `delete_server`, `power_on`, `power_off`, `reboot`
- Firewalls: `create_firewall`, `update_firewall`, `delete_firewall`, `set_firewall_rules`, `apply_firewall_to_resources`, `remove_firewall_from_resources`
- Volumes: `create_volume`, `delete_volume`, `attach_volume`, `detach_volume`, `resize_volume`
- SSH keys: `create_ssh_key`, `update_ssh_key`, `delete_ssh_key`

## Development

```bash
uv sync --frozen
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run pip-audit --desc on
```

## License

MIT. Original upstream author: Dennis Kruyt (`dkruyt/mcp-hetzner`). Hardened fork maintained by Skytek Labs ([source](https://github.com/skyteklabs/mcp-hetzner), [issues](https://github.com/skyteklabs/mcp-hetzner/issues)).
