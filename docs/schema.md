# Schema v0

Every concept is a markdown file with YAML frontmatter. The only required field
is `type` (Open Knowledge Format–compatible). Portable Context adds identity,
lifecycle, provenance, and trust.

JSON Schema: [`schema/portable-context.schema.json`](../schema/portable-context.schema.json)
(version in [`schema/VERSION`](../schema/VERSION)).

Inbox proposals: [`schema/inbox.schema.json`](../schema/inbox.schema.json). See [inbox.md](inbox.md).

## Frontmatter

| Field | Required | Notes |
| --- | --- | --- |
| `type` | yes | `fact` \| `preference` \| `behavior_rule` \| `project` \| `decision` \| `person` \| `org` \| `lesson` |
| `id` | recommended | Stable slug, `[a-z][a-z0-9._-]*` |
| `title` | recommended | Short. Also a Basic Memory entity title. |
| `permalink` | recommended | Basic Memory URI slug. Defaults to `id` with `.` → `-`. |
| `status` | | `active` \| `superseded` \| `expired` \| `draft` |
| `confidence` | | `high` \| `medium` \| `low` (or 0–1) |
| `created_at` / `updated_at` | | ISO date |
| `valid_from` / `valid_until` | | Compile drops expired items from CORE |
| `stale_after` | | Advisory freshness |
| `supersedes` | | List of ids; apply moves the old file to `archive/` |
| `superseded_by` | | Set on the archived file |
| `sources[]` | | `kind`, `harness`, optional `agent`, `ref`, `date` |
| `privacy` | | `public_ok` \| `instance_only` \| `redacted` |
| `generated` / `verified` | | OKF trust: agent-written vs human-confirmed |
| `core` | | Include a short form in CORE.md |
| `pin` | | Pin a decision into CORE |
| `tags` | | Freeform; Basic Memory indexes these |

`title`, `type`, `permalink`, and `tags` are the Basic Memory entity frontmatter.
Extra Portable Context fields are ignored by a BM indexer (additional properties).

## Body conventions (Basic Memory)

Where it is cheap, concept bodies may include:

```markdown
## Observations
- [role] Product manager at Northline
- [timezone] America/Denver

## Relations
- member_of [[Northline]]
- owns [[Atlas]]
```

- Observations: `- [category] fact` (optional `#tags` and `(context)`).
- Relations: `- relation_type [[Target Title]]` (wikilinks). Bare `- [[Target]]` is `links_to`.

These sections are optional. `pctx compile` includes `## Observations` lines in
CORE.md and omits `## Relations` (wikilinks stay in the source file).

## Typed bodies

| `type` | Body must include | CORE? |
| --- | --- | --- |
| `preference` | What to do / not do; scope (always vs task-type) | If `core: true` |
| `behavior_rule` | Standing process | Yes |
| `project` | Goal, current state, next step, blockers; prepend-only `## Updates — YYYY-MM-DD` | Index line only |
| `decision` | Decision, date, alternatives rejected, owner | Last 3 if `pin: true` |
| `person` / `org` | Relationship; how to work with them | On demand |
| `lesson` | Generic; no confidential proper nouns | If `core: true` |
| `fact` | One sentence (profile) | If `core: true` |

## Instance layout

```
context.yaml                 # privacy.deny_projects, deny_patterns_extra
profile/  behavior/          # thin shared core
projects/<slug>/
  manifest.yaml
  context.md
  knowledge/                 # optional
  decisions/                 # optional, project-owned
  .pctxignore
inbox/    archive/   logs/
CORE.md          # generated
render/          # chatgpt-custom-instructions.txt (compile). Pull writes dest/render/ only.
# pctx pull --harness grok|claude-project|chatgpt-project|grok-bot writes
# harness-native folders in --dest (instructions + files/ or SKILL.md)
.rulesync/       # generated input for rulesync (do not hand-edit)
```

`pctx compile` regenerates Core and stages `.rulesync/`. Hand-edits belong in the
source files.

## `context.yaml`

See `templates/instance/context.yaml`. No secrets. Provider **keys** are
environment variables only ([byok.md](byok.md)). Cadence, harnesses, import
caps, inbox retention, and compile budgets are documented in the README
[Customize](../README.md#customize) table. Unknown keys fail closed. Scan
config may only add patterns.
