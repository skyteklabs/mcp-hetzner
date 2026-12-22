# syntax=docker/dockerfile:1.7

FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS builder

COPY --from=ghcr.io/astral-sh/uv@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY mcp_hetzner ./mcp_hetzner
RUN uv sync --frozen --no-dev --no-editable


FROM builder AS test

COPY tests ./tests
RUN uv sync --frozen --no-editable
ENV PATH="/app/.venv/bin:$PATH"


FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS runtime

RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/python3.13/ensurepip /usr/local/lib/python3.13/site-packages/pip* /usr/local/bin/pip* \
    && addgroup -g 10001 -S app \
    && adduser -u 10001 -S -G app -H -s /sbin/nologin app

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="hetzner-mcp" \
      org.opencontainers.image.description="Hardened Model Context Protocol (MCP) server for Hetzner Cloud API" \
      org.opencontainers.image.source="https://github.com/skyteklabs/hetzner-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Skytek Labs"

USER 10001:10001

HEALTHCHECK NONE

ENTRYPOINT ["mcp-hetzner"]
CMD ["--transport", "stdio"]
