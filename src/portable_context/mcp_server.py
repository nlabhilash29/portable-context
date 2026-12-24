"""stdio and streamable-HTTP MCP server. Importing this module requires the `mcp` extra."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from portable_context import mcp_tools
from portable_context.mcp_instructions import MCP_WRITEBACK_INSTRUCTIONS

TOKEN_ENV = "PCTX_MCP_TOKEN"
HEALTH_PATHS = frozenset({"/health"})

_READ = ToolAnnotations(readOnlyHint=True)
_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False)


def _checked(root: Path, label: str, value: Any) -> Any:
    return mcp_tools.scan_payload(root, label, value)


def build_server(
    instance_root: Path,
    *,
    host: str = "0.0.0.0",
    port: int = 8000,
    stateless_http: bool = True,
    json_response: bool = False,
    http: bool = False,
) -> FastMCP:
    """Register the per-project tools with MCP annotations. Same tools on stdio and HTTP."""
    root = Path(instance_root).expanduser().resolve()
    os.environ["PCTX_PATH"] = str(root)
    server = FastMCP(
        "portable-context",
        instructions=MCP_WRITEBACK_INSTRUCTIONS,
        host=host,
        port=port,
        stateless_http=stateless_http,
        json_response=json_response,
        streamable_http_path="/mcp",
    )

    @server.tool(annotations=_READ)
    def get_core() -> str:
        """Return CORE compiled in memory from the live instance. Never reads CORE.md."""
        return _checked(root, "get_core", mcp_tools.get_core(root))

    @server.tool(annotations=_READ)
    def list_projects() -> list[dict]:
        """List visible project bundles (slug, title, privacy, attach). Denied slugs omitted."""
        return _checked(root, "list_projects", mcp_tools.list_projects(root, http=http))

    @server.tool(annotations=_READ)
    def get_project_context(project: str) -> dict:
        """Return one bundle's context.md, manifest, and knowledge index."""
        return _checked(
            root, "get_project_context", mcp_tools.get_project_context(root, project, http=http)
        )

    @server.tool(annotations=_READ)
    def search_context(
        query: str,
        limit: int = 20,
        project: str | None = None,
        allow_cross_project: bool = False,
    ) -> list[dict]:
        """Search titles, tags, and Observations. Omit project for shared core only."""
        return _checked(
            root,
            "search_context",
            mcp_tools.search_context(
                root,
                query,
                limit=limit,
                project=project,
                allow_cross_project=allow_cross_project,
                http=http,
            ),
        )

    @server.tool(annotations=_READ)
    def read_note(
        permalink: str,
        project: str | None = None,
        allow_cross_project: bool = False,
    ) -> str:
        """Read one concept by permalink. Bundle notes need project, attach, or allow_cross_project."""
        return _checked(
            root,
            "read_note",
            mcp_tools.read_note(
                root,
                permalink,
                project=project,
                allow_cross_project=allow_cross_project,
                http=http,
            ),
        )

    @server.tool(annotations=_WRITE)
    def propose_update(
        type: str,
        id: str,
        title: str,
        body: str,
        project: str | None = None,
    ) -> str:
        """Write a scanned inbox proposal tagged with project. Never applies or edits concepts."""
        dest = mcp_tools.propose_update(
            root, type=type, id=id, title=title, body=body, project=project, http=http
        )
        return _checked(root, "propose_update", str(dest))

    @server.custom_route("/health", methods=["GET"])
    async def health_check(_request: Request) -> Response:
        return JSONResponse({"ok": True, "service": "portable-context"})

    return server


def run_stdio(instance_root: Path) -> None:
    build_server(instance_root).run(transport="stdio")


def require_http_token(token: str | None = None) -> str:
    """Bearer secret from the caller or ``PCTX_MCP_TOKEN``. Refuse when unset."""
    value = token if token is not None else os.environ.get(TOKEN_ENV, "")
    if not str(value).strip():
        raise RuntimeError(
            f"{TOKEN_ENV} is unset; refusing to serve HTTP MCP. "
            "Set a bearer token (OAuth is a follow-up; see docs/connectors.md)."
        )
    return str(value)


def bearer_authorized(authorization: str | None, token: str) -> bool:
    """Constant-time compare of the Bearer token (via SHA-256 so lengths need not match)."""
    if not authorization:
        return False
    scheme, _, rest = authorization.partition(" ")
    if scheme.lower() != "bearer" or not rest:
        return False
    got = hashlib.sha256(rest.strip().encode("utf-8")).digest()
    expected = hashlib.sha256(token.encode("utf-8")).digest()
    return hmac.compare_digest(got, expected)


class BearerTokenMiddleware:
    """Require ``Authorization: Bearer`` on every HTTP path except ``/health``."""

    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self.token = token

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or ""
        if path.rstrip("/") in HEALTH_PATHS or path in HEALTH_PATHS:
            await self.app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }
        if bearer_authorized(headers.get("authorization"), self.token):
            await self.app(scope, receive, send)
            return

        body = json.dumps({"error": "unauthorized"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b'Bearer realm="portable-context"'),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def asgi_app(
    instance_root: Path,
    *,
    token: str | None = None,
    host: str = "0.0.0.0",
    port: int = 8000,
    json_response: bool = False,
) -> BearerTokenMiddleware:
    """Streamable-HTTP ASGI app with bearer auth. ``token`` or ``PCTX_MCP_TOKEN`` required."""
    expected = require_http_token(token)
    server = build_server(
        instance_root,
        host=host,
        port=port,
        stateless_http=True,
        json_response=json_response,
        http=True,
    )
    return BearerTokenMiddleware(server.streamable_http_app(), expected)


def run_http(
    instance_root: Path,
    *,
    host: str = "0.0.0.0",
    port: int = 8000,
    token: str | None = None,
    json_response: bool = False,
) -> None:
    """Serve streamable HTTP on ``host:port``. Bind ``0.0.0.0`` for Render."""
    import uvicorn

    app = asgi_app(
        instance_root,
        token=token,
        host=host,
        port=port,
        json_response=json_response,
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
