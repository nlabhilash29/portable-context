# Harnesses

MVP install uses **[rulesync](https://github.com/dyoshikawa/rulesync)** (MIT)
as the compiler from `.rulesync/` → native harness files. `pctx` writes the
input (CORE.md as a `root: true` rule, skills, enqueue hooks) and shells out
to `npx rulesync generate`. It does not vendor rulesync or duplicate per-harness
writers.

```bash
pctx compile --path ~/.portable-context   # CORE.md + .rulesync/ staging
pctx install --harness claude-code --harness cursor --dry-run
```

Requires Node `^22.22.2` (or `npx`). Pin: `rulesync@53`.

## Claude Code — `pctx install --harness claude-code`

`rulesync generate --global --targets claudecode --features rules,skills,hooks`

Writes `~/.claude/CLAUDE.md`, skills under `~/.claude/skills/`, and Stop /
SessionEnd / PreCompact hooks that **enqueue** (`pctx hook enqueue`). SessionEnd
default timeout is too short for distill.

User-scope CLAUDE.md does **not** hide project AGENTS.md.

## Cursor / Grok Build — `pctx install --harness cursor`

`rulesync generate --global --targets cursor,grokbuild --features rules,skills,hooks`

Cursor has **no on-disk user-rules file** (Customize → Rules is in-app). Global
`cursor` therefore installs skills (`~/.agents/skills/`, `~/.cursor/skills/`)
and hooks. Always-on Core for the TUI is `grokbuild` → `~/.grok/AGENTS.md`.

Global `pctx install` is still user-scope Core only. Named bundles go into a
**target repo** with `pctx pull`:

```bash
pctx pull atlas --dest /path/to/repo --harness cursor --harness claude-code
```

That writes dest `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/portable-context.md`, plus
uploadable dest `render/chatgpt-atlas.txt` and `render/claude-project-atlas.md`
(not copies under the instance `render/`).
Imported bundles default to `privacy: instance_only` and are refused on dest
export until you set `privacy: public_ok` in `projects/<slug>/manifest.yaml`.
Global install does not inline project context.

Native **project** surfaces (not rulesync — rulesync has no Claude / ChatGPT /
Grok Project writer) via `pctx pull <slug> --harness X`. All output is
scanned and fails closed:

| `--harness` | Destination layout | What to do with it |
| --- | --- | --- |
| `claude-project` | `claude-project/<slug>/instructions.md` + `files/` | Paste instructions into the Claude Project; upload `files/` |
| `chatgpt-project` | `chatgpt-project/<slug>/instructions.txt` + `files/` | Paste instructions (capped at 8000 chars as a **planning** ceiling — OpenAI has not published a project-instructions character limit; Core paste still uses `compile.chatgpt_max_chars`); upload `files/`. Plan file limits apply |
| `grok` | `grok-project/<slug>/instructions.md` + `files/` | Grok **Projects** exist at [grok.com/project](https://grok.com/project) (“Create custom workspaces, upload files for smarter chats”). The [changelog](https://grok.com/product/grok/changelog) documents a project config tab for instructions and a file panel. Chat uploads: [How do I upload files to Grok?](https://grok.com/help/files-and-data/how-do-i-upload-files-to-grok). Paste instructions; upload `files/`. Do not claim unpublished caps. Custom MCP is separate ([connectors](https://docs.grok.com/grok/connectors)) |
| `grok-bot` | `skills/<slug>/SKILL.md` (`name` + `description` frontmatter) | Copy into the Grok Bot shared skills folder |

Write-back: remote `propose_update` when MCP is connected; otherwise
`pctx inbox import <file> --project <slug>` (redacted, `inbox/` only).

Cloud Agents do not read `~/.cursor/mcp.json`. Keep skills in-repo or sync them.
See [mcp.md](mcp.md) for `pctx mcp`.

## Later (docs only in MVP; rulesync already knows these targets)

| Harness | rulesync `--targets` | Notes |
| --- | --- | --- |
| Codex | `codexcli` | Keep combined AGENTS.md under 32 KiB |
| Gemini CLI / Antigravity | `antigravity-cli` | Global `~/.gemini/GEMINI.md` |
| AGENTS.md | `agentsmd` | Project root |
| ChatGPT | — | Core paste `render/chatgpt-custom-instructions.txt`; project: `--harness chatgpt-project` |
| Grok (grok.com Projects) | — | `--harness grok` → instructions + files (verified: [grok.com/project](https://grok.com/project)) |
| Grok Bot | — | `--harness grok-bot` → `skills/<slug>/SKILL.md`; copy into `bot/skills/` (plugin hooks do not run) |

Compile emits `render/chatgpt-custom-instructions.txt` (length-capped by
`compile.chatgpt_max_chars`). Live install is rulesync.
