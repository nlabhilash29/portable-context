# MCP

`pctx mcp` is a **stdio** Model Context Protocol server for one instance. It is
read-only except `propose_update`, which writes `inbox/` only.

```bash
pip install 'portable-context[mcp]'
pctx mcp --path ~/.portable-context
# or: PCTX_PATH=~/.portable-context pctx mcp
```

Without the extra, the command exits with: `pip install 'portable-context[mcp]'`.

## Tools

| Tool | What it does |
| --- | --- |
| `get_core` | Return compiled `CORE.md` (compiles if stale) |
| `search_context` | Case-insensitive search over titles, tags, Observations; permalinks + snippets, capped |
| `read_note` | Read one concept by permalink; **refuses** paths outside the instance |
| `propose_update` | Schema-valid inbox file after a privacy scan; never applies or edits concepts |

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
