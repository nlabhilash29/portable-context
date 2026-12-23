"""stdio MCP server. Importing this module requires the `mcp` extra."""

from __future__ import annotations

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from portable_context import mcp_tools


def run_stdio(instance_root: Path) -> None:
    root = Path(instance_root).expanduser().resolve()
    os.environ["PCTX_PATH"] = str(root)
    server = FastMCP("portable-context")

    @server.tool()
    def get_core() -> str:
        """Return compiled CORE.md, compiling first if stale."""
        return mcp_tools.get_core(root)

    @server.tool()
    def search_context(query: str, limit: int = 20) -> list[dict]:
        """Search concept titles, tags, and Observations. Returns permalinks + snippets."""
        return mcp_tools.search_context(root, query, limit=limit)

    @server.tool()
    def read_note(permalink: str) -> str:
        """Read one concept by permalink. Refuses paths outside the instance."""
        return mcp_tools.read_note(root, permalink)

    @server.tool()
    def propose_update(type: str, id: str, title: str, body: str) -> str:
        """Write a scanned inbox proposal. Never applies or edits concepts."""
        dest = mcp_tools.propose_update(root, type=type, id=id, title=title, body=body)
        return str(dest)

    server.run(transport="stdio")
