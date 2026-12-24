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

## Use this template

This public repo is a GitHub **template** with **zero personal data**
(synthetic `examples/jordan-vale/` only). Do not put your profile here.

1. [Use this template](https://github.com/nlabhilash29/portable-context/generate)
2. Install the CLI from your copy (or from git, not PyPI):

```bash
pipx install .
# or: pip install "portable-context @ git+https://github.com/nlabhilash29/portable-context@main"
```

3. Create **your** private instance (separate repo):

```bash
pctx init --github --repo YOU/my-context
# edit ~/.portable-context/profile/working-style.md
pctx compile && pctx install --harness cursor --dry-run
pctx import --from ~/notes --dry-run    # any folder layout; scanner prints first
# Imported bundles default to privacy: instance_only (not exported).
# Public dest export: set privacy: public_ok in projects/<slug>/manifest.yaml
# Owner local export of your own private bundles (this run only):
# pctx pull learning --allow-private --harness claude-project --dest ~/pctx-out/claude
```

## Five-minute harness quickstarts

Synthetic slug: `atlas` from `examples/jordan-vale`. Copy-paste, then swap
in your instance path. Write-back is MCP `propose_update` when a connector
is attached; otherwise `pctx inbox import session.txt --project atlas`.

### Claude (Projects + custom connector)

```bash
pctx pull atlas --path examples/jordan-vale --harness claude-project --dest ./out
# Paste out/claude-project/atlas/instructions.md into the Claude Project.
# Upload out/claude-project/atlas/files/
pip install "portable-context[mcp] @ git+https://github.com/nlabhilash29/portable-context@main"
# After you deploy YOUR MCP (Render button below):
# Claude → Search and tools → Connectors → Add custom connector
# Server URL https://YOUR-HOST/mcp (HTTPS :443 only). Auth: API key header,
# scheme Bearer, value of PCTX_MCP_TOKEN. Free = 1 custom connector.
# The model should call propose_update with a project tag (never secrets/PII).
```

Docs: [connectors.md](docs/connectors.md), [harnesses.md](docs/harnesses.md).

### ChatGPT (Projects — upload route only)

```bash
pctx pull atlas --path examples/jordan-vale --harness chatgpt-project --dest ./out
# Paste out/chatgpt-project/atlas/instructions.txt into the ChatGPT Project.
# Upload out/chatgpt-project/atlas/files/  (plan file limits apply)
```

This repo does **not** ship a ChatGPT MCP connector. ChatGPT uses the
manual `pctx pull <slug> --harness chatgpt-project` upload route. Write-back
is `pctx inbox import session.txt --project atlas` (or a one-time
`pctx import --from export.zip`). See [connectors.md](docs/connectors.md).

### Grok (verified only)

```bash
pctx pull atlas --path examples/jordan-vale --harness grok --dest ./out
# grok.com Projects: paste out/grok-project/atlas/instructions.md
# upload out/grok-project/atlas/files/
```

Verified: [grok.com/project](https://grok.com/project) (“Create custom
workspaces, upload files for smarter chats”); changelog documents a project
**instructions** tab and a **file** panel
([changelog](https://grok.com/product/grok/changelog)). Chat uploads:
[How do I upload files to Grok?](https://grok.com/help/files-and-data/how-do-i-upload-files-to-grok).
Custom MCP (separate, in-app write-back): [connectors](https://docs.grok.com/grok/connectors)
→ grok.com/connectors → New Connector → Custom → public `https://YOUR-HOST/mcp`
plus bearer `PCTX_MCP_TOKEN`. Official docs (2026-10-10) say custom connectors
are available to all Grok users; Business/Enterprise admins provision
org-wide. See UNCERTAINTIES in [daily-sync.md](docs/design/daily-sync.md).
The model should call `propose_update` with a `project` tag. Do not claim
unpublished caps.

### Grok Bot (skills)

```bash
pctx pull atlas --path examples/jordan-vale --harness grok-bot --dest ./out
# Copy out/skills/atlas/SKILL.md into the bot shared skills folder
# (frontmatter name + description). Plugin hooks do not run.
```

### Owner: private instance_only export

Imported bundles stay `privacy: instance_only`. To load **your** private
bundles into **your** harness uploads, opt in for that invocation only.
`--dest` is required and must be a local directory **outside any git working
tree** (including nested or bare repos under dest) and outside the instance
repo. Unset `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_COMMON_DIR` first. The
scanner still fail-closes. Do not commit or share the dest. HTTP MCP is
unchanged.

```bash
pctx pull learning --allow-private --harness claude-project --dest ~/pctx-out/claude
# Paste ~/pctx-out/claude/claude-project/learning/instructions.md into the Claude Project.
# Upload ~/pctx-out/claude/claude-project/learning/files/
```

`--allow-private` is not a config or env default. `privacy.deny_projects`
slugs stay refused. Attached `instance_only` bundles are included only when
named on the command line.

### Claude Code (workdir + local sources)

```bash
pctx pull atlas --path examples/jordan-vale --dest .
# writes CLAUDE.md (and AGENTS.md / .cursor/rules/) into THIS repo
pctx mcp --path examples/jordan-vale   # stdio MCP; see docs/mcp.md
pctx sources add --tool claude-code --root ~/.claude/projects/<encoded-cwd> --project atlas
```

### Cursor (workdir + local sources)

```bash
pctx pull atlas --path examples/jordan-vale --dest .
pctx sources add --tool cursor --root ~/.cursor/projects/<slug>/agent-transcripts --project atlas
```

### Codex (workdir + local sources)

```bash
pctx pull atlas --path examples/jordan-vale --harness codex --dest .
pctx sources add --tool codex --root ~/.codex/sessions --project atlas
```

`pctx install` stays **user-global Core only**. Node
`^22.22.2` + [rulesync](https://github.com/dyoshikawa/rulesync) `@53` for a
live global install; `--dry-run` lists files without it.

Local session ingest is opt-in (`pctx sources add`); `pctx sources run` writes
**pending** inbox suggestions. Scheduled `pctx sync` (daily by default) applies
**approved** only. See [daily-sync.md](docs/design/daily-sync.md).

## Deploy your own MCP (Render)

Nothing is shared or hosted by us. One click on **your** Render account.
Render generates `PCTX_MCP_TOKEN`. You paste **your** private instance
`owner/name` and a **read-only** GitHub token.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/nlabhilash29/portable-context)

Do **not** deploy from the maintainers' side without the captain's word.
Details: [docs/connectors.md](docs/connectors.md). Cloudflare is omitted
(Containers need a paid Workers plan, wrangler, and a Durable Object wrapper;
no one-click path).

Try the synthetic example (no account, no keys):

```bash
pctx compile --path examples/jordan-vale
pctx install --path examples/jordan-vale --harness claude-code --harness cursor --dry-run
pctx inbox apply --path examples/jordan-vale examples/jordan-vale/inbox/2026-12-20T1400-cursor.md
# --all applies only review: approved; the sample proposal is review: pending
```

## Two layers

| Layer | Where | What |
| --- | --- | --- |
| Framework (this repo) | public | schema, `pctx`, skills, scanners |
| Instance | **private** git repo | your markdown concepts, `CORE.md`, inbox |

Do not fork this repo and fill `examples/` with real data. Run `pctx init`.

## Project bundles

The portable unit is a **project folder**, not vendor memory. Core preferences
stay a thin shared layer. Each project is `projects/<slug>/` (`context.md`,
optional `knowledge/`, `manifest.yaml`). One command loads named bundles into
whatever harness you are in this week:

```bash
pctx pull atlas onboarding --dest .
# AGENTS.md, CLAUDE.md, .cursor/rules/, render/chatgpt-atlas.txt, …
pctx pull atlas --harness claude-project --dest ./out
pctx pull atlas --harness chatgpt-project --dest ./out
pctx pull atlas --harness grok --dest ./out
pctx pull atlas --harness grok-bot --dest ./out
pctx import --from ~/personal-os/projects/atlas --slug atlas
# default privacy: instance_only. Public dest export: set privacy: public_ok in
# projects/<slug>/manifest.yaml
# Owner local export: pctx pull learning --allow-private --harness claude-project --dest ~/pctx-out/claude
pctx link atlas --into onboarding
pctx inbox propose --project atlas --type project --id project.atlas --title Atlas
pctx inbox import session.txt --project atlas
```

| | Memory | Moves between harnesses? | Native files? | Write-back | Privacy |
| --- | --- | --- | --- | --- | --- |
| Mem0 / OpenMemory | Hosted vectors | Their API | No | Automatic recall | Vendor |
| basic-memory | Local markdown wiki | As files | No CLAUDE.md / AGENTS.md | Direct edits | Filesystem |
| Claude memory / Projects | Vendor + Project uploads | No | Claude only | Claude's memory | Anthropic |
| **This** | Git bundles + thin core | `pctx pull <slug>` | Yes, each harness's files | Reviewed inbox, tagged by project | Deterministic scan; `deny_projects` / `.pctxignore` |

Overlap: all four store “what to remember.” basic-memory is the closest
(markdown on disk; we interop on frontmatter). None of the others compile a
named folder into AGENTS.md **and** a ChatGPT upload **and** route session
updates back through a scanned inbox.

See [docs/design/project-bundles.md](docs/design/project-bundles.md).

## Commands

| Command | LLM? | What it does |
| --- | --- | --- |
| `pctx init` | no | Copy `templates/instance`. `--github` creates a private repo via `gh` |
| `pctx pull` | no | No args: clone/fetch + global install. With slugs: write those bundles into `--dest`. `--harness` selects cursor / claude-code / claude-project / chatgpt-project / grok / grok-bot. `--allow-private` (owner, per run) exports named `instance_only` bundles to a local `--dest` outside git |
| `pctx compile` | no | `CORE.md` + ChatGPT paste + `.rulesync/` |
| `pctx install` | no | rulesync user-scope Core. Named bundles: `pctx pull <slug> --dest` |
| `pctx import` | no | Any folder layout → bundles (`README`/`CLAUDE`/`AGENTS`/`context.md`). `--map`, `--dry-run` |
| `pctx link` | no | Read-only attach of project A onto project B |
| `pctx scan` | no | Regex + entropy + denylist |
| `pctx inbox apply` | no | Merge a proposal after schema + secret scan. `--project` filters |
| `pctx inbox import` | no | Redact a conversation summary into `inbox/` only, tagged by project |
| `pctx distill` | **BYOK** | Transcript → inbox proposals |
| `pctx mcp` | no | stdio MCP, or `--http` streamable HTTP (install the `[mcp]` extra from git) |
| `pctx sync` | no | Apply **approved** inbox proposals (scheduled sync, daily by default) |
| `pctx sync schedule` | no | Set cadence in `context.yaml` and regenerate the workflow cron |

## Customize

Forkers pick cadence and other preferences in **instance** `context.yaml` (not in code).
`pctx sync schedule weekly --hour 9 --timezone America/New_York` writes the knobs
and the matching GitHub UTC cron. Unknown keys/values fail closed.

| Key | Default | Allowed | Example |
| --- | --- | --- | --- |
| `sync.cadence` | `daily` | `daily` \| `weekly` \| `monthly` \| `cron:<5-field UTC>` | `weekly` |
| `sync.hour` | `7` | 0–23 (named cadences only; refused with `cron:`) | `9` |
| `sync.minute` | `17` | 0–59 (named cadences only) | `30` |
| `sync.weekday` | `mon` | `sun`–`sat` (weekly; named cadences only) | `fri` |
| `sync.monthday` | `1` | 1–28 (monthly; named cadences only) | `15` |
| `sync.timezone` | `UTC` | IANA name (named cadences only; `cron:` is always UTC) | `America/New_York` |
| `sync.auto_approve` | `false` | YAML boolean `true` \| `false` (quoted `"true"` is refused) | `false` |
| `sync.dedupe_min_chars` | `40` | integer ≥ 1 | `80` |
| `sources.cadence` | `daily` | same vocabulary as `sync.cadence` | `daily` |
| `sources.hour` / `.minute` / `.weekday` / `.monthday` / `.timezone` | `7` / `20` / `mon` / `1` / `UTC` | same ranges as `sync.*` | `--minute 20` |
| `harnesses` | `cursor` enabled (`claude-code` off) | mapping `{name: {enabled, scope}}` or a list of names | `[cursor, claude-code]` |
| `default_harness` | `cursor` | known harness name | `claude-code` |
| `import.max_total_bytes` | `2GiB` | integer bytes or `KiB`/`MiB`/`GiB`; CLI `--max-size` overrides | `1GiB` |
| `import.max_member_bytes` | `512MiB` | integer bytes or `KiB`/`MiB`/`GiB` | `256MiB` |
| `inbox.retention_days` | `null` (keep forever) | `null` or 0–3650; prunes **applied** + **rejected** only | `90` |
| `compile.core_max_bytes` | `24000` | integer ≥ 256 (floats/booleans/negatives refused) | `32000` |
| `compile.core_max_lines` | `180` | integer ≥ 10 | `220` |
| `compile.chatgpt_max_chars` | `4900` | integer ≥ 256 | `4900` |
| `compile.chatgpt_project_max_chars` | `8000` | integer ≥ 256 | `8000` |
| `compile.context_max_bytes` / `knowledge_max_bytes` / `export_max_bytes` / `agents_max_bytes` | `24000` / `48000` / `65536` / `32768` | integer ≥ 256; instance default for new bundle budgets | `48000` |
| `privacy.deny_patterns_extra` | `[]` | list of regex strings (adds detectors) | `['\\bleak\\b']` |
| `scan.extra_patterns` | `[]` | list of regex strings (adds detectors) | `['\\binternal-id\\b']` |
| `scan.strict` | omit / `true` | `true` only (`false` is refused) | `true` |
| `providers.*` | see template | known providers; secrets stay in env | `openai.model: gpt-6-luna` |

`pctx sync schedule --check` (also in test CI and at the start of the scheduled workflow) fails if `.github/workflows/pctx-sync.yml` cron drifts from `sync.*`. GitHub cron is UTC. Named cadences convert `hour`/`timezone` at generation time; `cron:<expr>` is **always UTC and written verbatim** (`--hour` / `--timezone` with `cron:` is refused). DST in `sync.timezone` is **not** auto-updated until you re-run `pctx sync schedule`; `--check` accepts any UTC offset that zone uses in the current or next year so a winter-generated cron still matches in summer. Monthly schedules that convert across a UTC date boundary are refused (no day 29–31). The workflow cron line must be exactly `- cron: '<expr>'` (or double quotes) on one line. GitHub scheduled workflows can be delayed. Cadence more frequent than hourly is refused. `pctx install` with no `--harness` installs **cursor only**, matching main, unless `harnesses` in `context.yaml` enables more.

**Deliberately fixed** (not knobs — privacy and product invariants):

- `instance_only` default on import and HTTP MCP refusal of `instance_only` unless `PCTX_MCP_SERVE_INSTANCE_ONLY` — fail-closed export
- Unknown / denied / `.pctxignore`-hidden slugs are never listed or writable over HTTP (generic `unknown project`)
- Review gate: only `review: approved` proposals merge on `pctx sync` / `inbox apply --all`
- GitHub Action permissions stay `contents: write` only
- No ChatGPT connector (ChatGPT has no custom write-back connector route; use `pctx pull --harness chatgpt-project`)
- Built-in secret and PII detectors cannot be disabled or loosened; config may only **add** patterns or set `scan.strict: true`
- `--allow-private` is an owner-only per-invocation `pctx pull` flag, not a `context.yaml` or env default

Remote MCP deploy/connect notes: [docs/connectors.md](docs/connectors.md).
Do not deploy without the captain's word.

See [docs/schema.md](docs/schema.md), [docs/harnesses.md](docs/harnesses.md),
[docs/inbox.md](docs/inbox.md), [docs/privacy.md](docs/privacy.md),
[docs/byok.md](docs/byok.md), [docs/fork.md](docs/fork.md),
[docs/mcp.md](docs/mcp.md), [docs/connectors.md](docs/connectors.md).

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
