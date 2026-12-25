# Inbox

Harnesses never commit to `main`. They write **one proposal per file** under
`inbox/`. `pctx inbox apply` is the merge gate (schema + privacy scan).

## Filename

`YYYY-MM-DDTHHMM-<harness>.md` (UTC). Extra suffix if the slot is taken.

## Frontmatter

Required: `type`, `action` (`add` \| `update` \| `supersede`).

Also set: `harness`, `session_id`, concept fields (`id`, `title`, …), `generated`,
`verified`. Optional `project:` tags the proposal to a bundle; apply writes
decisions into `projects/<slug>/decisions/` and every other tagged type into
`projects/<slug>/knowledge/`. `type: project` **requires** a valid `project:`
slug matching `^[a-z0-9][a-z0-9_-]{0,63}$`; the folder is that slug, never
derived from the concept id. Apply refuses if `projects/<slug>/` does not
already exist — create the bundle first with `pctx import`. Never writes a
partial bundle.

Body: the concept body that will be stored.

## Apply rules

1. Same `id` + `add`/`update` → merge into the existing file; `sources[]` append-only.
   Overlay only fields the proposal actually set. `created_at`, `generated`,
   `verified`, `privacy`, and `core` are preserved unless present (`pctx inbox
   propose --core` / `--no-core`; omitted leaves `core` unchanged).
2. `supersede` → archive the superseded concept(s) first (`status: superseded`, move to `archive/`), then write the new file. Never delete. Refuses if the destination is occupied by a different concept, or if the new id equals a superseded id.
3. Privacy scan hits → refuse.
4. `status: draft` is promoted to `active` on the written concept (apply is the human review step). The inbox file itself keeps `draft`.
5. Applied proposals move to `inbox/applied/`.

## Commands

```bash
pctx inbox propose --type preference --id pref.example --title "…" --harness cursor
pctx inbox propose --project atlas --type project --id project.atlas --title Atlas --body "…"
pctx inbox propose --action update --type preference --id pref.example --title "…" --body ""
pctx inbox propose --action supersede --supersedes pref.old --type preference --id pref.new --title "…"
pctx inbox list --path ~/.portable-context
pctx inbox apply inbox/2026-12-20T1400-cursor.md
pctx inbox apply --all
pctx inbox apply --approved
pctx inbox review --approve lesson.example
pctx inbox import notes/session.txt --project atlas
pctx sync
```

MCP `propose_update` and `pctx sources run` write `review: pending`. `pctx
inbox apply --all`, `pctx inbox apply --approved`, and scheduled `pctx sync`
merge **only** `review: approved`. Pending, rejected, and files with no
`review` field stay in `inbox/`; `--all` prints how many it skipped.
Applying one file by path still bypasses the gate (explicit human command).
Auto-approve is off by default (`sync.auto_approve: false`); scan findings
are never auto-approved.

`pctx inbox import` is the write-back path when the harness has no MCP
(`propose_update`). It redacts a pasted or exported conversation summary,
tags `project:`, and writes **only** `inbox/` — never concept files.

One-time Claude.ai / ChatGPT data exports: `pctx import --from export.zip`
(not this inbox command). See [daily-sync.md](design/daily-sync.md).

`--action update` with an empty body keeps the existing concept body. `add`
or `update` for an id that already exists does not write default
`created_at` / `generated` / `verified` / `privacy` / `status` into the
proposal; those defaults apply only when creating a new file.

Stop / SessionEnd hooks only **enqueue** JSON to `inbox/raw/` (fast). Extraction
is the write-back skill or a later `pctx distill`.
