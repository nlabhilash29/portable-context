# MCP

`pctx mcp` is a **stdio** Model Context Protocol server for one instance. It is
read-only except `propose_update`, which writes `inbox/` only.

Not published on PyPI. Install the CLI (and the MCP extra) from git:

```bash
pip install "portable-context[mcp] @ git+https://github.com/nlabhilash29/portable-context@v0.1.0"
pctx mcp --path ~/.portable-context
# or: PCTX_PATH=~/.portable-context pctx mcp
```

The `v0.1.0` tag is created at merge; until then use a commit SHA or the
placeholder `<ref>` the same way instance CI does. Without the extra, the
command names that git install line.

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
