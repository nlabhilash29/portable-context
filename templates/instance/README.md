# Personal Portable Context instance

This repository is **your** context layer (identity, working style, projects, decisions).
It is not the Portable Context framework.

- Keep this repo **private**.
- Do not open pull requests against the public framework with files from here.
- Secrets never belong in these files. Keys live in environment variables.

## Daily loop

```bash
pctx pull                          # fetch + compile + install
# work in Claude Code / Cursor
pctx inbox list
pctx inbox apply inbox/SOME.md
pctx compile && pctx install --harness cursor --harness claude-code
```

Edit concept files under `profile/`, `behavior/`, `projects/`. Then compile.
Do not hand-edit `CORE.md`.
