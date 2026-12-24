# Project Context Bundles

Design for Portable Context after v0.1.0 (`main` at merge of PR #1). The first
commit on this branch was analysis only. Slices 1–8 below are the
implementation on `feat/project-bundles`.

The unit of portability is not “the user’s memory.” Existing products already
do memory. The unit is a **project context bundle**: one folder per project,
with its own context and an optional knowledge base, that any harness can
pull by name. Core preferences stay a thin shared layer on top. Write-back
still goes through the reviewed inbox, but **into that project**.

Synthetic examples below use the fictional Atlas / Onboarding slugs from
`examples/jordan-vale/`. No real names or companies.

## Gap analysis against `main`

### What already supports this

- **Per-project files exist as a concept type.** `destination_for` in
  `src/portable_context/concept.py` writes `type: project` to
  `projects/<slug>/context.md`. The example instance has
  `examples/jordan-vale/projects/{atlas,onboarding,context-layer}/context.md`
  plus `projects/_index.md`. Schema in `docs/schema.md` requires goal, state,
  next step, blockers, and prepend-only `## Updates`.
- **Compile knows projects exist, but only as an index.**
  `src/portable_context/compile.py` copies `projects/_index.md` into CORE.md
  (or one-liners from project concepts). Full `context.md` is **not** inlined.
  Budgets live in `templates/instance/context.yaml`
  (`core_max_bytes: 24000`, `core_max_lines: 180`, `chatgpt_max_chars: 4900`).
- **Render targets for Core, not for a named project.** Compile writes
  `CORE.md`, `render/chatgpt-custom-instructions.txt`, and `.rulesync/rules/00-portable-context.md`
  (`compile_instance` in `src/portable_context/compile.py`,
  `stage_rulesync` in `src/portable_context/rulesync_wrap.py`).
  `docs/harnesses.md` documents user-scope `~/.claude/CLAUDE.md`,
  `~/.grok/AGENTS.md`, and a later Gemini `~/.gemini/GEMINI.md`. ChatGPT is a
  paste file. Live install is `rulesync generate --global`.
- **MCP is instance-wide.** `src/portable_context/mcp_server.py` exposes
  `get_core`, `search_context`, `read_note`, `propose_update` as documented in
  `docs/mcp.md`. `read_note` can open a project file by permalink
  (`project-atlas`) or path. There is no `project` parameter.
- **Inbox is the right write-back shape, scoped to the instance.**
  `src/portable_context/inbox.py` + `docs/inbox.md`: propose redacts, apply
  scans and refuses, never commits. Stop/SessionEnd hooks enqueue to
  `inbox/raw/` (`src/portable_context/hook.py`). Distill is BYOK
  (`src/portable_context/distill.py`).
- **`pctx pull` is instance fetch, not project load.**
  `src/portable_context/pull.py` clones/fetches the instance repo, compiles,
  then `pctx install`. `docs/fork.md` daily loop is `pctx pull` with no args.
- **Install adapters are global.** `src/portable_context/install.py` /
  `expected_install_paths` in `src/portable_context/rulesync_wrap.py`. A test
  locks this: `test_install_help_has_no_project_flag` in
  `tests/test_review_fixes.py` asserts `pctx install --help` has no
  `--project`. `docs/harnesses.md`: “Project-level `AGENTS.md` is not written.”
- **Privacy gate is real and instance-shaped.** `docs/privacy.md` /
  `src/portable_context/scan.py`: redact on enqueue, distill, propose; refuse
  on apply and compile. Public denylist + `privacy.deny_patterns_extra`.
  `scan_tree` skips `.git` and similar via `_should_skip_dir`; it has **no**
  per-project ignore. `privacy: instance_only` is a frontmatter label, not a
  folder exclusion.

### What’s missing

- `pctx pull atlas [onboarding …]` — load one or several **named** bundles
  into a workdir or harness.
- `--project` on compile, install, inbox propose/apply.
- Bundle **manifest**, `knowledge/` (or `knowledge_base/`), and per-project
  `decisions/`.
- Import from an existing tree such as `projects/*/context.md` plus a
  `knowledge_base/` (the “personal OS” layout).
- MCP: `list_projects`, `get_project_context`, a `project` argument,
  explicit cross-project read, proposals tagged by project.
- Per-project render into a **target repo** (`AGENTS.md`, `CLAUDE.md`,
  `.cursor/rules`) and an uploadable Claude Projects / ChatGPT file.
- Bring project A into project B (`pctx link` / `attach`).
- Per-project size budget (today only CORE / ChatGPT Core slice).
- Exclude work-confidential project folders (`deny_projects` + `.pctxignore`)
  on import, compile, pull, and export.

### What’s wrong (not just incomplete)

1. **The product’s core unit is the instance, not the project.** README “Two
   layers” and `pctx pull` treat “my second brain” as one blob. CORE always
   lists every active project. Search hits Atlas from an Onboarding session.
2. **`pctx pull` means the opposite of the needed command.** Today: refresh
   the whole instance into `~/.portable-context` and rewrite **user-global**
   harness files. Needed: materialize **named** bundles into **this** Claude
   Project, Cursor repo, or ChatGPT upload.
3. **Install cannot target a workdir.** Global CLAUDE.md / AGENTS.md is the
   right place for the thin preference layer. It is the wrong place for Atlas
   warehouse freshness. Project AGENTS.md is documented as out of scope;
   `--project` is tested absent.
4. **Write-back does not know which project the conversation was in.** Inbox
   files live in instance `inbox/`. Apply uses `type` to pick
   `projects/<slug>/context.md` vs `profile/`. A session that was “about
   Atlas” can still propose a preference or a different project’s update.
5. **Knowledge is not a bundle.** `CONCEPT_DIRS` in `concept.py` is
   `profile`, `behavior`, `projects`, `decisions`, `world`, `lessons`.
   Decisions and people are instance-global. There is no `knowledge/` or
   import mapper from `knowledge_base/`.
6. **Confidential work cannot stay out of a pull.** Regex denylist does not
   hide a folder. Scanning the whole tree means a client project’s markdown
   is in the instance search set unless the user never committed it.

## Design

### On-disk layout

Keep one private instance. Core stays thin. Each project is a bundle:

```
context.yaml                 # instance + bundle index, deny_projects
profile/  behavior/          # shared preferences / standing rules only
projects/
  _index.md                  # name, one-line state, privacy
  atlas/
    manifest.yaml            # slug, title, imports, attach, budgets
    context.md               # goal / state / next / blockers / Updates
    knowledge/               # optional second brain (notes, specs)
    decisions/               # decisions that belong to Atlas
    .pctxignore              # extra exclusions inside this bundle
inbox/                       # still reviewed; frontmatter carries project:
render/                      # generated; per-slug export files
```

`manifest.yaml` (synthetic):

```yaml
slug: atlas
title: Atlas
privacy: instance_only
source:
  kind: import
  path: ~/personal-os/projects/atlas
attach: []                   # other slugs readable in this workdir
budgets:
  context_max_bytes: 24000
  knowledge_max_bytes: 48000
  export_max_bytes: 65536
```

**Import.** `pctx import --from ~/personal-os/projects/atlas --slug atlas`
maps `context.md` → `projects/atlas/context.md` and `knowledge_base/` (or
`knowledge/`) → `projects/atlas/knowledge/`. Refuse or redact via the
scanner before write. Do not invent permalinks from real employer paths;
the source path stays local in the manifest.

Decisions that are clearly project-owned live under the bundle.
Instance-level `decisions/` remains for cross-cutting calls. `world/` and
`lessons/` stay shared unless a bundle copies a note by permalink.

### CLI scoping

| Command | v0.1.0 | Bundle behavior |
| --- | --- | --- |
| `pctx pull` (no args) | clone/fetch instance + global install | keep as **instance sync** |
| `pctx pull atlas [onboarding]` | n/a | compile thin core + named bundles; write into `--dest` (default: cwd) |
| `pctx compile` | whole instance → CORE | CORE + ChatGPT paste + `.rulesync/` |
| `pctx install` | user-global only | rulesync Core; named bundles use `pctx pull <slug> --dest` |
| `pctx inbox propose --project atlas` | untagged | `project: atlas` in frontmatter; apply writes that bundle |
| `pctx link atlas --into onboarding` | n/a | add Atlas to Onboarding `manifest.attach` (read, not merge) |
| `pctx import --from DIR` | n/a | scan, then copy into a new bundle |
| `pctx pull <slug> --harness X` | n/a | native Claude / ChatGPT / Grok Project folders or Grok Bot `SKILL.md` |
| `pctx mcp --http` | stdio only | streamable HTTP at `/mcp`; bearer `PCTX_MCP_TOKEN` |
| `pctx inbox import FILE --project` | n/a | redact a conversation summary into `inbox/` only |

`pctx pull atlas` in a git workdir writes (after scan):

- `AGENTS.md` and/or `CLAUDE.md` — Core stub + Atlas context (+ attached)
- `.cursor/rules/` if `--harness cursor`
- dest `render/chatgpt-atlas.txt` and `render/claude-project-atlas.md` as
  **uploadable** ChatGPT / Claude Projects files (not copied into the instance)

Gemini stays a documented rulesync target (`docs/harnesses.md`); pull can
emit `GEMINI.md` in the dest when `--harness gemini` is implemented.

### MCP

Same stdio server, instance path unchanged. Add:

- `list_projects` — slugs, titles, privacy, attach list (no bodies).
- `get_project_context(project)` — `context.md` + manifest; optional
  knowledge index. Compiles if stale.
- `project` on `search_context`, `read_note`, `propose_update` — default
  **this** project when the client passes it; omit = shared core only, not
  “search everything.”
- `read_note(..., project=None, allow_cross_project=false)` — cross-project
  read is explicit (attached slugs, or a flag). Atlas notes are not visible
  from Onboarding by default.
- `propose_update` writes `project:` on the inbox file. Apply routes to
  that bundle. Missing project + `type: project` uses the id slug as today.

### Bringing A into B

Prefer **attach** over copy: `pctx link atlas --into onboarding` records a
read-only include. `pctx pull onboarding` then renders Onboarding + the
Atlas context slice (budgeted). Copy (`pctx pull atlas --dest ../other-repo`)
is for a different workdir or harness, not for duplicating markdown.

### Size budget

Per bundle, compiled export must fit the strictest native file we write:

| Surface | Default cap | Why |
| --- | --- | --- |
| Shared CORE.md | 24 KiB / 180 lines | existing compile |
| Bundle `context.md` compile slice | 24 KiB | same order as CORE |
| Knowledge included in a pull | 48 KiB, titles + first sections | avoid dumping the wiki |
| `AGENTS.md` in dest | 32 KiB | Codex/AGENTS.md note in `docs/harnesses.md` |
| ChatGPT upload | `compile.chatgpt_max_chars` for Core; separate larger project file | 4900 chars is Core-only |
| Claude Project upload | 64 KiB markdown | one file to drop on the Project |

Overflow truncates with a marker and a pointer at `knowledge/` / permalinks.
Pull fails closed if the scanner finds anything in the rendered bytes.

### Privacy on import and export

Every import, pull, compile, and export runs the same `portable_context.scan`
gate as compile (refuse, do not silently redact on export). Propose still
redacts-then-writes.

**Excluding work-confidential folders:**

1. `privacy.deny_projects: [client-x]` in `context.yaml` — those slugs are
   absent from `list_projects`, `pctx pull`, compile index, and MCP search.
2. Instance `.pctxignore` and `projects/<slug>/.pctxignore` — gitignore
   syntax; skipped by `load_concepts`, MCP reads, and pull/render only.
   `scan_tree` never skips ignored paths.
3. `privacy: instance_only` on a bundle manifest — may live in the private
   git instance, never in a dest `AGENTS.md` or upload file **unless** the
   owner passes `pctx pull <slug...> --allow-private --dest DIR` for that
   invocation. The flag lifts the instance_only gate only for the named
   slugs. `--dest` is required and must be a local path outside any git
   working tree and outside the instance repo; dest must not be a symlink
   or traverse one (`refuse_symlinks`). Dest is resolved non-strictly
   before the git walk so a missing segment plus `..` cannot skip a repo.
   Nested `.git` entries and bare repos (`HEAD` + `objects/` + `refs/`)
   under dest are refused, as is a dest that is a file or has a file parent.
   `--allow-private` refuses when `GIT_DIR`, `GIT_WORK_TREE`, or
   `GIT_COMMON_DIR` is set. URL dests are refused from the raw `--dest`
   string. A dest `.gitignore` that is not a regular file is refused
   before any private write; a missing `.gitignore` is created with
   exclusive-create. Instance containment uses `samefile` and, on a
   case-insensitive filesystem, a normcase prefix check. The fail-closed secret scan still
   runs first. `.pctxignore`, `privacy.deny_projects`, HIDDEN/ignored
   content, budgets, and membership rules are unchanged; `deny_projects`
   slugs stay refused. Attached instance_only bundles are omitted unless
   also named on the command line (notice only). Rendered output gets a
   `# PRIVATE (do not commit or share)` header; if dest has no `.gitignore`,
   one containing `*` is written. A one-line stderr warning names the slugs
   and dest. There is no config or env default. Global install, Core, HTTP
   MCP, and `PCTX_MCP_SERVE_INSTANCE_ONLY` are unchanged. Without the flag,
   dest export still refuses instance_only. Stdio MCP may read instance_only
   bundles; HTTP MCP refuses unless `PCTX_MCP_SERVE_INSTANCE_ONLY` is set.
4. Public denylist unchanged (`scanners/public-denylist.txt` synthetic;
   local + `PCTX_PUBLIC_DENYLIST` for real terms, gitignored).

Do not put confidential client names in the framework repo or in this doc.

## Comparison (honest)

| | Memory model | Moves between harnesses? | Native harness files? | Write-back | Privacy |
| --- | --- | --- | --- | --- | --- |
| **Mem0 / OpenMemory** | Hosted (and former OSS) vector memory; MCP at `mcp.mem0.ai`. README already: not a dependency. | Via their API, not your folders. | No. | Automatic-ish recall, not a reviewed git inbox. | Vendor + whatever you send them. |
| **basic-memory** | Local markdown wiki + MCP. We already interop on frontmatter (`docs/schema.md`). AGPL; we do not vendor it. | The wiki is portable as files. | No CLAUDE.md / AGENTS.md / rulesync. | Direct file edits / its MCP, not our inbox gate. | File permissions; no `pctx scan`. |
| **Claude memory + Projects** | Vendor memory plus per-Project uploads/instructions. | No. Cursor does not see a Claude Project. | Claude-only. | Claude’s own memory, not git. | Anthropic-side. |
| **This (target)** | User-owned git bundles + thin core. | `pctx pull <slug>` into Claude Code, Cursor, ChatGPT paste, Gemini, others. | Yes — written into each harness’s files. | Reviewed inbox, tagged by project. | Deterministic scanner; deny_projects / `.pctxignore`. |

**Overlap.** All four store “what to remember.” basic-memory overlaps hardest:
same markdown-on-disk idea; we already mimic its entity conventions so a BM
MCP can index an instance. Mem0 overlaps on “MCP tools for recall.” Claude
Projects overlap on “this conversation has a project-shaped packet.” None of
them compile a named folder into AGENTS.md/CLAUDE.md **and** a ChatGPT
upload **and** route session updates back to that folder through a scanned
inbox.

## Milestone plan (about one week)

Five slices. Each should leave `main` installable; no silent change to
global `pctx install` until slice 3.

1. **Bundle layout + import.** `manifest.yaml`, `knowledge/`, `.pctxignore`,
   `deny_projects`. `pctx import --from` for a `context.md` + `knowledge_base/`
   tree. Scan before write. Fixture: synthetic Atlas import. No install change.
2. **`pctx pull <slug…>` + `--project` on inbox.** Positional slugs
   vs no-arg instance sync. Propose/apply honor `project:`.
3. **Target-repo render via `pctx pull <slug> --dest`.** Write dest `AGENTS.md` /
   `CLAUDE.md` / `.cursor/rules` and `render/chatgpt-<slug>.txt` +
   `render/claude-project-<slug>.md`. Global install remains Core-only.
4. **MCP.** `list_projects`, `get_project_context`, `project` on search /
   read / propose; default isolation; explicit cross-project read; tagged
   proposals. `docs/mcp.md` + `tests/test_mcp.py`.
5. **`pctx link`, budgets, privacy proofs.** Attach A into B without copy.
   Enforce per-bundle byte caps. Tests: denied slug absent from pull/MCP;
   export refuse on findings; Core-only session cannot search Atlas.
6. **Remote MCP.** Streamable-HTTP transport on the existing server:
   `pctx mcp --http --port`. Same
   per-project tools. Auth: bearer from `PCTX_MCP_TOKEN`, constant-time
   compare, refuse when unset. OAuth is a follow-up (`docs/connectors.md`);
   the SDK's OAuth stack is not a small stdlib add-on. Annotations:
   `readOnlyHint: true` on every read tool; `readOnlyHint: false`,
   `destructiveHint: false` on `propose_update`. Every response scanned,
   fail closed; `deny_projects` / `.pctxignore` never served. Ship
   `render.yaml` + Dockerfile + connector docs for grok.com / Claude /
   ChatGPT custom MCP (those surfaces take remote URLs, not stdio; plan
   limits apply). **Do not deploy** without the captain's word. Tests: auth
   refusal, annotations, project isolation over HTTP.
7. **Native render targets** via `pctx pull <slug> --harness X`. Each
   project maps onto that harness's own project structure. All output
   scanned, fail closed.
   - `claude-project`: `claude-project/<slug>/instructions.md` plus `files/`
     to upload into a Claude Project.
   - `chatgpt-project`: `chatgpt-project/<slug>/instructions.txt` within a
     conservative planning cap (OpenAI has not published a *project*
     instructions character limit; global custom instructions stay on
     `compile.chatgpt_max_chars`) plus `files/`.
   - `grok`: verified 2026-12 against [grok.com/project](https://grok.com/project)
     (“Create custom workspaces, upload files for smarter chats”) and the
     [Grok changelog](https://grok.com/product/grok/changelog) (project
     config tab for **instructions**, file panel / uploads). Chat uploads:
     [How do I upload files to Grok?](https://grok.com/help/files-and-data/how-do-i-upload-files-to-grok).
     Custom MCP is separate: [Connectors](https://docs.grok.com/grok/connectors).
     Do not claim unpublished file caps or sharing semantics. Output:
     `grok-project/<slug>/instructions.md` plus `files/`.
   - `grok-bot`: `skills/<slug>/SKILL.md` with frontmatter `name` +
     `description`, for a shared skills folder.
8. **Write-back per harness.** Remote `propose_update` where MCP is
   available (stdio or the HTTP connector). Otherwise
   `pctx inbox import <file> --project <slug>` for a pasted or exported
   conversation summary: tagged by project, redacted, **only ever into
   `inbox/`**.

9. **Forkability.** The public repo is a GitHub **template** (zero personal
   data). `pctx init --github --repo YOU/my-context` creates the forker's
   private instance. `pctx import --from DIR` auto-detects any folder layout
   (`context.md` / `README.md` / `CLAUDE.md` / `AGENTS.md` as context, the
   rest as knowledge), with `--map` and `--dry-run` (plan + scanner findings,
   no write). Remote MCP is self-hosted per user: Deploy to Render button
   (`generateValue` for `PCTX_MCP_TOKEN`, prompt for the forker's instance
   repo + read-only GitHub token). Cloudflare Containers can run Python
   but need a paid Workers plan, wrangler, Docker, and a Durable Object
   wrapper — no one-click equivalent, so it stays out. README: 5-minute
   harness quickstarts (synthetic). **Do not deploy** without the captain.

Out of this milestone: OAuth for ChatGPT custom MCP, applying the Render
blueprint (captain's word), Gemini global install (docs already),
auto-distill into the right bundle from hook cwd heuristics.

## Scheduled sync (daily by default)

Claude/Grok MCP write-back, scheduled `pctx sync` (daily by default), local `pctx sources`, and
one-time `pctx import --from export.zip` are documented in
[daily-sync.md](daily-sync.md).

## Decision log

| Date | Decision |
| --- | --- |
| 2026-12 | Default dest/upload export allowlists `privacy: public_ok` only. `instance_only` stays in the private instance. |
| 2026-12 | HTTP MCP refuses `instance_only` unless `PCTX_MCP_SERVE_INSTANCE_ONLY` is set. Stdio MCP may read them. |
| 2026-12-24 | Captain-approved: `pctx pull <slug...> --allow-private` lets the owner of a private instance export named `instance_only` bundles into a local `--dest` they chose. Explicit per invocation; no config/env default. `--dest` required; refuse missing dest, dest inside any git working tree, symlink dest, dest inside the instance. Scan, deny_projects, ignore, budgets, membership unchanged. Attached instance_only included only if named. PRIVATE header, dest `.gitignore` `*` when absent, stderr warning. HTTP MCP unchanged. |
