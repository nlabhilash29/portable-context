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

Project-level `AGENTS.md` is not written by `pctx install` (global/user-scope
only). Compile emits a ChatGPT paste file under `render/`.

Cloud Agents do not read `~/.cursor/mcp.json`. Keep skills in-repo or sync them.
See [mcp.md](mcp.md) for `pctx mcp`.

## Later (docs only in MVP; rulesync already knows these targets)

| Harness | rulesync `--targets` | Notes |
| --- | --- | --- |
| Codex | `codexcli` | Keep combined AGENTS.md under 32 KiB |
| Gemini CLI / Antigravity | `antigravity-cli` | Global `~/.gemini/GEMINI.md` |
| AGENTS.md | `agentsmd` | Project root |
| ChatGPT | — | paste `render/chatgpt-custom-instructions.txt` |
| Grok Bot | — | copy skills into `bot/skills/` (plugin hooks do not run) |

Compile emits `render/chatgpt-custom-instructions.txt` (length-capped by
`compile.chatgpt_max_chars`). Live install is rulesync.
