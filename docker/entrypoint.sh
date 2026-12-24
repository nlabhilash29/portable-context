#!/bin/sh
# Clone the private instance if needed, then serve streamable HTTP on 0.0.0.0:$PORT.
# Git auth is handled by `pctx pull` (Python), not this script — keeps the scanner clean.
set -eu
PORT="${PORT:-10000}"
INSTANCE="${PCTX_PATH:-/data/instance}"

if [ ! -f "${INSTANCE}/context.yaml" ] && [ -n "${PCTX_REPO:-}" ]; then
  mkdir -p "$(dirname "${INSTANCE}")"
  pctx pull --repo "${PCTX_REPO}" --home "${INSTANCE}" --skip-install
fi

export PCTX_PATH="${INSTANCE}"
exec pctx mcp --http --host 0.0.0.0 --port "${PORT}" --path "${INSTANCE}"
