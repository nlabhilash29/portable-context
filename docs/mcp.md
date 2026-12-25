# MCP

`pctx mcp` is a Model Context Protocol server for one instance. Default
transport is **stdio**. `pctx mcp --http --port` serves streamable HTTP at
`/mcp` with the same tools. It is read-only except `propose_update`, which
writes `inbox/` only. Health is `GET /health` (no auth).

HTTP MCP does not serve `privacy: instance_only` bundle content unless
`PCTX_MCP_SERVE_INSTANCE_ONLY` is set. Stdio MCP may read instance_only
bundles, including attached ones. Dest/upload export always omits
instance_only attached bundles.

Remote connectors (Claude custom connectors and Grok custom MCP) need the
HTTP URL, not stdio. ChatGPT is **not** a connector for this server — use
`pctx pull <slug> --harness chatgpt-project`. See [connectors.md](connectors.md).
Do not deploy the bundled Render blueprint without the captain's word.

The FastMCP ``instructions`` field tells the model to call ``propose_update``
with a ``project`` tag for durable decisions/preferences/facts, and never to
propose secrets or PII.

Not published on PyPI. Install the CLI (and the MCP extra) from git:

```bash
pip install "portable-context[mcp] @ git+https://github.com/nlabhilash29/portable-context@main"
pctx mcp --path ~/.portable-context
# or: PCTX_PATH=~/.portable-context pctx mcp
# HTTP (requires PCTX_MCP_TOKEN): pctx mcp --http --port 8000
```

Until a version tag exists, install from `main` (or a commit SHA). Instance CI
uses the same git URL with a substituted ref. Without the extra, the command
names that git install line.

## Tools

| Tool | What it does |
| --- | --- |
| `get_core` | Return compiled `CORE.md` (compiles if stale) |
| `list_projects` | Visible bundle slugs, titles, privacy, attach list (no bodies). `privacy.deny_projects` omitted |
| `get_project_context` | One bundle's `context.md`, manifest, knowledge index |
| `search_context` | Titles, tags, Observations. Omit `project` for **shared core only**; pass a slug (plus attach) to search that bundle. `allow_cross_project` is explicit |
| `read_note` | One concept by permalink; **refuses** paths outside the instance. Bundle notes need `project`, an attach, or `allow_cross_project` |
| `propose_update` | Schema-valid inbox file after a privacy scan; optional `project` tag; never applies or edits concepts. Annotations: `readOnlyHint false`, `destructiveHint false` |

Read tools set `readOnlyHint: true`. HTTP auth is the Authorization request
header with scheme Bearer, value from `PCTX_MCP_TOKEN` (refused when unset).
Every response is scanned and fails closed. Denied / `.pctxignore` projects
are never served.

## Claude Code

`~/.claude.json` (or project `.mcp.json`):

```json
{
  "mcpServers": {
    "portable-context": {
      "command": "pctx",
      "args": ["mcp", "--path", "/home/YOU/.portable-context"]
    }
  }
}
```

## Cursor

Cursor Settings → MCP, or `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "portable-context": {
      "command": "pctx",
      "args": ["mcp"],
      "env": { "PCTX_PATH": "/home/YOU/.portable-context" }
    }
  }
}
```

## Claude Desktop

`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "portable-context": {
      "command": "pctx",
      "args": ["mcp", "--path", "/home/YOU/.portable-context"]
    }
  }
}
```

## Basic Memory interop

Concept files use Basic Memory–compatible frontmatter and Observations/Relations.
You can point **Basic Memory’s own MCP server** at the same instance directory
instead of (or besides) `pctx mcp`. That is file-format interop only; this repo
does not vendor AGPL code.
