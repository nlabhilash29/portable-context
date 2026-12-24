# Portable Context

Git-native, harness-disposable **context layer**. Schema, CLI (`pctx`), Agent
Skills, and a privacy scanner. Your facts live in a **private instance repo**;
this public repo is the framework only.

License: **Apache-2.0**. Sample data is fictional (Jordan Vale at Northline).

## Why

Harness memory (Claude Code, Cursor, ChatGPT, …) is vendor-shaped and not
yours. Portable Context is a markdown wiki you own, compiled into a small
always-on `CORE.md` and installed into whatever tools you use this month.

Compile and install make **zero LLM calls**. Distill is bring-your-own-key.

## Privacy guarantees

Deterministic gates **block and redact the listed categories at every write
path**; anything outside them relies on review. Enforcement is regex + entropy
+ denylist code in `portable_context.scan`, not prompts.

| Point | What happens |
| --- | --- |
| Capture (`pctx hook enqueue`) | Payload is redacted before `inbox/raw/` is written |
| Distill | Transcript is redacted **before** it is sent to the provider; LLM output is redacted **before** the inbox file is written |
| `pctx inbox propose` / MCP `propose_update` | Redact-then-write (same function); proposals are never applied automatically |
| `pctx inbox apply` | Hard gate: refuse if any finding remains |
| `pctx compile` | Hard gate: scans CORE.md, ChatGPT paste, and `.rulesync` rule content **before writing**; any finding is a hard error |
| Pre-commit | Instance template runs `pctx scan --path .` **after** `pre-commit install`; `--no-verify` bypasses it |
| CI | Push/PR workflows run `pctx scan` and fail on findings — this is the always-on gate. Undeclared binaries (`.pdf` / archives / images / office) fail unless listed in `scanners/binary-allow.txt` |
| Public-repo denylist | `pctx scan --public` adds name/employer denylist (this framework clone) |

Detected categories (always, including instance `pctx scan --path .`):

- API keys/tokens: `sk-` / `sk-proj-` / `sk-svcacct-`, `sk-ant-`, `ghp_` / `gho_` / `ghu_` / `ghr_` / `ghs_`, `github_pat_`, `AKIA` / `ASIA`, Slack `xox[baprs]-`, Google `AIza` (35), Groq `gsk_`, Hugging Face `hf_`, xAI `xai-`, Stripe `sk_live_` / `rk_live_`, GitLab `glpat-`, npm `npm_`, Google OAuth `ya29.`, JWTs (`eyJ…`). JSON-escaped `\n`/`\r`/`\t` counts as a token boundary
- AWS secret-access-key assignments (`aws_secret_access_key` followed by `=` and a 40-char value)
- `password` / `passwd` / `pwd` / `*_PASS` / `*_PWD` / `secret` / `secret key` / `api key` / `access key` / `auth token` / `*_token` / `access token` / `refresh token` / `api token` assignments (spaces, `_`/`-`, camelCase; `=>` and spaced hyphen separators; JSON; YAML `|`/`>` block scalars and dash-item sequences). Skips YAML/JSON literals, placeholders, `$NAME`/`${NAME}`/`$(cmd)`, path-like PWD equals (`/` `~` `$` `.` only), env lookups without a second quoted literal, type names, and a short schema-word list. Ordinary English after those keys is a finding — rephrase
- URL userinfo passwords (after `://`, including empty username `redis://:` then password then `@host`)
- Private keys (`BEGIN`/`END` PEM/PGP blocks, including JSON-escaped newlines). Overlapping spans are merged (union)
- High-entropy values assigned to secret-like keys
- OTP / verification-code phrases (up to five words between keyword and 4–8 digits, JSON `"otp": "…"`, underscore keys); markdown emphasis/backticks around the key or digits are still findings
- Luhn-valid card numbers (13–19 digit prefixes on group boundaries); case-insensitive PAN; labeled Aadhaar / Aadhar (`number` / `No.` / `is` / `card`)
- Phones including `+91`, 3-3-4 groups, parenthesized NANP / `+44 (0)…`, international `+<cc>` E.164, and an optional trunk `0` before a 10-digit mobile; not 10-digit runs inside UUIDs or hex tokens ≥16 chars that contain a–f
- Bank account labels (`Bank account:`, `Acct:`, `account number is`, `account_number`, `accountNumber`) with 8+ digits
- Authorization Bearer / Basic tokens (including quoted JSON/Python keys); password-is prose; CLI password option flags
- Emails except `example.com` / `example.org` / `example.net`, `@2x.png`-style assets, `git@host` remotes, and `user@host:` with no whitespace after the colon and a path-shaped first token
- Instance `privacy.deny_patterns_extra` from `context.yaml`

**Limits:** unknown token formats are not detected. Regex cannot recognise
free-text personal names, street addresses, or confidential prose. A sentence
that looks like `password` plus a colon plus words is a finding — rephrase.
Pre-commit only runs after `pre-commit install` and can be skipped with
`--no-verify`; CI on push/PR is the always-on gate. Review inbox proposals
before apply. Details: [docs/privacy.md](docs/privacy.md).

## Quickstart

```bash
# from a clone of this repository (not on PyPI):
pipx install .
# or: pip install -e ".[dev]"
# or from git: pip install "portable-context @ git+https://github.com/nlabhilash29/portable-context@v0.1.0"

pctx init --path ~/.portable-context
# edit profile/working-style.md, then:
pctx compile --path ~/.portable-context
pctx install --path ~/.portable-context --harness cursor --dry-run
pctx scan --public   # this public repo; omit --public on a private instance
pip install "portable-context[mcp] @ git+https://github.com/nlabhilash29/portable-context@v0.1.0"
pctx mcp --path ~/.portable-context   # stdio MCP; see docs/mcp.md
```

Try the synthetic example (no account, no keys):

```bash
pctx compile --path examples/jordan-vale
pctx install --path examples/jordan-vale --harness claude-code --harness cursor --dry-run
pctx inbox apply --path examples/jordan-vale --all   # demo only; copy the tree first
```

`pctx install` needs Node `^22.22.2` and [rulesync](https://github.com/dyoshikawa/rulesync)
(`npx rulesync@53` is enough). `--dry-run` still lists the files it would write
if rulesync is missing.

## Two layers

| Layer | Where | What |
| --- | --- | --- |
| Framework (this repo) | public | schema, `pctx`, skills, scanners |
| Instance | **private** git repo | your markdown concepts, `CORE.md`, inbox |

Do not fork this repo and fill `examples/` with real data. Run `pctx init`.

## Commands

| Command | LLM? | What it does |
| --- | --- | --- |
| `pctx init` | no | Copy `templates/instance` |
| `pctx pull` | no | Clone/fetch, compile, install |
| `pctx compile` | no | `CORE.md` + ChatGPT paste file + `.rulesync/` staging |
| `pctx install` | no | Call **rulesync** to write user-scope harness files |
| `pctx scan` | no | Regex + entropy + denylist |
| `pctx inbox apply` | no | Merge a proposal after schema + secret scan |
| `pctx distill` | **BYOK** | Transcript → inbox proposals |
| `pctx mcp` | no | stdio MCP (install the `[mcp]` extra from git) |

See [docs/schema.md](docs/schema.md), [docs/harnesses.md](docs/harnesses.md),
[docs/inbox.md](docs/inbox.md), [docs/privacy.md](docs/privacy.md),
[docs/byok.md](docs/byok.md), [docs/fork.md](docs/fork.md),
[docs/mcp.md](docs/mcp.md).

## Concept files

Markdown + YAML frontmatter. Compatible with [Basic Memory](https://github.com/basicmachines-co/basic-memory)
entity conventions so a BM MCP server can index an instance **as files**
(no AGPL code in this repo):

```yaml
---
type: preference
id: pref.working-style
title: Working style
permalink: pref-working-style
tags: [working-style]
---
```

Optional body sections: `## Observations` (`- [category] fact`) and
`## Relations` (`- member_of [[Other Title]]`).

## Prior art and what we reuse

- **[basic-memory](https://github.com/basicmachines-co/basic-memory)** (AGPL-3.0) — markdown wiki + MCP. **Interop only** (frontmatter `title`/`type`/`permalink`/`tags`, observations, relations). We do not vendor or copy AGPL code. `pctx mcp` is our stdio server; you can alternatively point Basic Memory’s MCP at the same instance.
- **[Obelyth/cortex](https://github.com/Obelyth/cortex)** (AGPL-3.0) — graph memory + MCP. **Not used.** Same AGPL rule; overlapping problem, different store.
- **[aviskaar/open-context](https://github.com/aviskaar/open-context)** (MIT) — chat-history import and preference extraction. **Noted for a future `pctx distill` path; not in MVP.**
- **[Mem0 MCP](https://docs.mem0.ai/platform/mcp)** (hosted) — OpenMemory OSS was wound down in 2026; hosted MCP remains at `mcp.mem0.ai`. **Not a dependency.** Local git markdown + BYOK instead.
- **[intellectronica/ruler](https://github.com/intellectronica/ruler)** (MIT) — one source → many harness rule files. **Not chosen:** skills/hooks/MCP coverage and release cadence are weaker than rulesync for this CLI.
- **[dyoshikawa/rulesync](https://github.com/dyoshikawa/rulesync)** (MIT) — **chosen.** `pctx compile` writes `.rulesync/` from `CORE.md` + skills + enqueue hooks; `pctx install` is a thin wrapper around `rulesync generate --global`. We do not write per-harness adapters.

## Layout

```
schema/            JSON Schema v0
src/portable_context/   pctx CLI
templates/         instance skeleton
skills/            three Agent Skills (SKILL.md)
scanners/          public denylist (synthetic committed terms)
prompts/           distill prompt (swap models, not code)
examples/jordan-vale/   synthetic instance
docs/
```
