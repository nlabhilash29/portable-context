# Scheduled sync (daily by default)

Write-back so a Portable Context instance stays current without pasting.
Four parts. All of them keep the fail-closed privacy invariants:
`instance_only` / `public_ok`, `.pctxignore`, symlink refusal,
`owner_of` / `restriction_of`, no cross-project moves, scan before write.

See also [project-bundles.md](project-bundles.md), [connectors.md](../connectors.md),
[inbox.md](../inbox.md).

## 1. In-app write-back (Claude and Grok only)

The HTTP MCP server sets FastMCP `instructions` (`portable_context.mcp_instructions.MCP_WRITEBACK_INSTRUCTIONS`):
call `propose_update` with a `project` tag when something durable comes up;
never propose secrets or PII. Proposals land in `inbox/` with `review: pending`.

**Claude (custom connector)** — public HTTPS `:443` URL at `/mcp`. Free plans:
one custom connector. Auth: API key header, scheme Bearer, `PCTX_MCP_TOKEN`.
Steps: [connectors.md](../connectors.md).

**Grok (custom MCP connector)** — [Connectors](https://docs.grok.com/grok/connectors)
(updated 2026-10-10): grok.com/connectors → Custom → public `/mcp` URL.
Docs say available to **all Grok users**. Business / SuperGrok Business /
Enterprise / Government admins provision org-wide connectors.
[Connector management](https://docs.grok.com/grok/connector-management).
**Uncertain:** whether a free consumer Grok plan can actually add a custom
MCP connector in the product UI; confirm against grok.com/connectors on the
account you care about.

**ChatGPT is not a connector.** Use:

```bash
pctx pull <slug> --harness chatgpt-project --dest ./out
```

## 2. Scheduled sync (GitHub Action, daily by default)

Template workflow: `templates/instance/.github/workflows/pctx-sync.yml`
(copied by `pctx init`). Default cron `17 7 * * *` (07:17 UTC) plus `workflow_dispatch`.
Override in instance `context.yaml` (`sync.cadence`, `sync.hour`, `sync.timezone`, …)
and run `pctx sync schedule` to rewrite **only** the `- cron:` line.
`pctx sync schedule --check` fails if the workflow drifts from the config.
Permissions: `contents: write` only. GitHub cron is UTC. Named cadences convert
from `sync.timezone` at generation time; `cron:` expressions are UTC and written
verbatim. DST is not auto-updated (`--check` accepts any offset the zone uses
this or next year). Monthly conversion across a UTC date boundary is refused.
GitHub schedules can be delayed. Cadence more frequent than hourly is refused.

`pctx sync`:

- **No-op** when `context.yaml` is missing (public template / this framework repo).
- Applies only inbox files with `review: approved`. Pending and rejected stay.
- Dedupes only when applying would change nothing. A supersede is never a
  duplicate. Same-id add/update is a duplicate only if the merged concept
  equals the stored one; different-id text equality applies only to `add`.
  An approved duplicate is archived to `inbox/applied` (consumed, same as apply).
- Fail-closed privacy scan of the tree **before** apply and **before** commit.
  Any finding refuses the commit.
- Respects `owner_of` / `restriction_of` / deny_projects (via `apply_proposal`).
  Proposals tagged with a `privacy.deny_projects` or `.pctxignore`-hidden slug
  are **skipped** (left in `inbox/` with a reason). Never moves content across
  projects.
- Commits with `pctx sync: apply N approved inbox proposal(s)`.

`pctx inbox apply --all` and `pctx inbox apply --approved` use the same
filter without the git commit, and `--all` prints how many pending or
unreviewed proposals it skipped. A specific file path still applies.

## 3. Local chat-log sources

Opt-in allowlist in **instance-local** `sources.yaml` (gitignored, never in
the public repo). Commands:

```bash
pctx sources add          # interactive detector, or --tool --root --project
pctx sources list
pctx sources remove ID    # takes effect immediately
pctx sources run          # scheduled job (daily by default) → pending inbox suggestions
pctx sources schedule     # set sources.cadence; prints crontab/launchd (never installs them)
pctx inbox review         # list pending; --approve / --reject ids
```

`pctx sources run` never reads a path that is not ticked. Symlinks in or
escaping a ticked root are refused. Summaries are redacted and scanned first
(`review: pending`, project-tagged). Auto-approve is `sync.auto_approve: false`
in `context.yaml` (off by default). Scan findings are **never** auto-approved.

BYOK: `pctx sources run --provider anthropic` (or openai / gemini / groq /
openai_compatible) uses `portable_context.providers`. With no `--provider`,
an **extractive heuristic** runs (no LLM) so tests stay offline.

### Default session-store paths

| Tool | Path | Notes |
| --- | --- | --- |
| Claude Code | `~/.claude/projects/<encoded-cwd>/*.jsonl` | Override: `CLAUDE_CONFIG_DIR`. Encoded cwd replaces `/` with `-`. |
| Cursor | `~/.cursor/projects/<slug>/agent-transcripts/**/*.jsonl` | Agent transcripts only. |
| Codex | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` | Override: `CODEX_HOME`. |

Windows uses `%USERPROFILE%` in place of `~` (same relative segments).

**Uncertain (not read, not claimed):**

- Claude Code: exact Windows drive-letter encoding in `<encoded-cwd>`;
  whether `~/.config/claude` is used on some installs.
- Cursor: older IDE chat stored in `store.db` / protobuf (not JSONL). This
  ship reads **agent-transcripts JSONL only**.
- Codex: `~/.codex/archived_sessions/` layout; whether `CODEX_HOME` on
  Windows is `%USERPROFILE%\.codex` vs another directory.

### Local scheduler (not installed automatically)

Launchd (macOS) example — save as `~/Library/LaunchAgents/com.pctx.sources.plist`
yourself if you want it:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.pctx.sources</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/env</string>
    <string>pctx</string>
    <string>sources</string>
    <string>run</string>
    <string>--path</string>
    <string>/Users/YOU/.portable-context</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>7</integer><key>Minute</key><integer>20</integer></dict>
</dict>
</plist>
```

Cron example (Linux / macOS):

```
20 7 * * * /usr/bin/env pctx sources run --path "$HOME/.portable-context"
```

The CLI never writes launchd plists or crontab entries.
`pctx sources schedule` and `pctx sync schedule` print examples from
`sources.*` / `sync.*` in `context.yaml`.

## Customize (no rigid setups)

Cadence is **daily by default**, but forkers change it in instance `context.yaml`
without editing Python. `pctx sync schedule <cadence> --hour --timezone …`
rewrites **only** the workflow `- cron: '<expr>'` line (quoted, one line). Named
cadences convert from `sync.timezone` to GitHub UTC at generation time; `cron:`
is always UTC and copied verbatim (`--timezone` is refused with `cron:`). DST is
not auto-updated (`--check` accepts any offset the zone uses this or next year).
Monthly schedules that would land on a different UTC date are refused. GitHub can
delay scheduled jobs. `pctx sync schedule --check` is merge-blocking drift
detection. `pctx install` with no `--harness` installs cursor only unless
`harnesses` is configured.

Full key table: [README Customize](../../README.md#customize).

**Deliberately not knobs:** `instance_only` defaults and HTTP MCP refusal;
unknown/hidden slug errors; the approved-only review gate; Action
`contents: write` only; no ChatGPT connector; built-in secret/PII detectors
(config may only add patterns or `scan.strict: true`).

## 4. One-time bulk import

```bash
pctx import --from ~/Downloads/export.zip --dry-run
pctx import --from ~/Downloads/export.zip
```

Never scheduled, never nagged. Manual re-run is allowed and **idempotent**
(same export `source.id` skips). `--dry-run` prints the mapping and writes
nothing. Each export project or conversation group becomes a private
`privacy: instance_only` bundle. The scanner stays on: groups with findings
are skipped and listed.

### ChatGPT export format

Official product: Settings → Data controls → Export. Community-observed
shape (OpenAI does not publish a schema):

- Zip containing `conversations.json` — an array of conversations.
- Each conversation has `title`, `id` / `conversation_id`, `current_node`,
  and a `mapping` tree of nodes with `parent` + `message.content.parts`.

**Uncertain:** official field names; whether ChatGPT “projects” appear as a
separate file; `create_time` units; plugin/tool message `parts` that are not
strings.

### Claude.ai export format

Official product: Claude support documents a data export ZIP of
conversations and user data
([Export your data](https://support.claude.com/en/articles/9451549-how-to-export-your-claude-data)
or the in-app export). Community-observed JSON:

- `conversations.json` — conversations with `uuid`, `name`, and
  `chat_messages` (sometimes `messages`) with `sender` + `text`.
- `projects.json` — `uuid` / `name`. Conversations may have `project_uuid`.

**Uncertain:** whether `projects.json` is always present vs
`projects/<uuid>.json`; `chat_messages` vs `messages`; whether
`project_uuid` is on every conversation; extra files (`users.json`,
attachments). Newer Claude exports can be a **split** layout: a manifest
plus `conversations-000.zip`, `conversations-001.zip`, … Nested-zip parsing
is **not supported**. `pctx import` detects that shape and fails with a
message telling you to flatten to a single zip that contains
`conversations.json`.

## Inbox review

```bash
pctx inbox review --approve lesson.sources-abc
pctx inbox review --reject lesson.sources-xyz
pctx inbox apply --approved
pctx sync
```

Missing `review` is **not** approved. `pctx inbox apply --all` skips those
and prints a count. Human `pctx inbox apply FILE` still applies a specific
file.
