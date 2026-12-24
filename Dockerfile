# Streamable-HTTP MCP server for Portable Context.
# Bind 0.0.0.0:$PORT. Do not bake secrets. Instance data is cloned at boot
# (Render's filesystem is ephemeral unless a disk is attached at /data).
FROM python:3.12-slim AS build

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY schema ./schema
COPY templates ./templates
COPY skills ./skills
COPY scanners ./scanners
COPY prompts ./prompts
RUN pip install --no-cache-dir --prefix=/install ".[mcp]"

FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /install /usr/local
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
    && groupadd --system pctx \
    && useradd --system --gid pctx --home-dir /data --create-home pctx \
    && mkdir -p /data \
    && chown -R pctx:pctx /data

USER pctx

ENV PORT=10000 \
    PYTHONUNBUFFERED=1 \
    PCTX_PATH=/data/instance
EXPOSE 10000

# Health: GET /health (no auth). MCP: POST /mcp (Bearer PCTX_MCP_TOKEN).
ENTRYPOINT ["/entrypoint.sh"]
