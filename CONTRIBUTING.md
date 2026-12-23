# Contributing

This is the **public framework**. Keep real personal data out of PRs.

## Rules

- License is Apache-2.0. Do **not** vendor or copy AGPL code (including
  [basic-memory](https://github.com/basicmachines-co/basic-memory) and Cortex).
  File-format compatibility and MCP interop are fine.
- Harness install goes through **rulesync** (`src/portable_context/rulesync_wrap.py`).
  Do not add a new per-harness file writer without a documented gap rulesync
  cannot cover.
- Sample concepts stay fictional. `pctx scan --public` is merge-blocking.
- No secrets, PANs, Aadhaar, card numbers, or API keys in the tree.
- Distill is BYOK. Never commit keys or a default vendor account.

## Dev setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install   # optional; runs pctx scan --public
pytest
pctx scan --public
```

Node `^22.22.2` is required only for a **live** `pctx install` (not `--dry-run`).

## Tests

Acceptance coverage lives in `tests/`. A change to compile, install, scan,
inbox, or distill should update those tests.

## Commits

Small, logical commits. Do not include `CORE.md`, `.rulesync/`, or
`examples/jordan-vale/render/` generated files (ChatGPT paste only).
