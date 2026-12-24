# Fork and go

This repository is the **framework** (schema, CLI, skills, scanners). It is a
GitHub **template** with **zero personal data**. Your facts live in a
**separate private instance**.

Do **not** put real profile data into a copy of this repo. Use **Use this
template**, then `pctx init`.

## Use this template

1. Open [Use this template](https://github.com/nlabhilash29/portable-context/generate).
2. Create your copy of the **framework** (public or private). Still no personal files.
3. Install the CLI from that copy (or from this upstream).
4. Create your **private instance** (next section).

If GitHub does not show the green **Use this template** button yet, the
captain still needs to enable Template repository in Settings (the
integration token used here got `403` on `PATCH is_template=true`).

## 1. Install the CLI

```bash
# from a clone of this repository
uv tool install .
# or
pipx install .
```

## 2. Create a private instance

```bash
pctx init --github --repo YOU/my-context
# local files land in ~/.portable-context
# --github runs: gh repo create YOU/my-context --private --source ~/.portable-context --push
# without --github the same gh line is printed for you to run
```

Import an existing notes tree (any layout). Dry-run first:

```bash
pctx import --from ~/notes --dry-run
pctx import --from ~/notes --map atlas=./work/atlas --map onboarding=./onboard
pctx import --from ~/personal-os/projects/atlas --slug atlas
```

Each folder's `context.md`, `README.md`, `CLAUDE.md`, or `AGENTS.md` (first
match) becomes the bundle context; everything else is `knowledge/`. The
scanner runs before write and on dry-run.

## 3. Write a few concepts

Edit `profile/working-style.md` and `behavior/standing-rules.md` (copy the
frontmatter shape from `docs/schema.md` or `examples/jordan-vale`).

```bash
pctx compile
pctx install --harness claude-code --harness cursor
```

## 4. Daily

```bash
export PCTX_REPO=YOU/my-context
pctx pull                    # instance sync + global Core install
pctx pull atlas --dest .     # this workdir: AGENTS.md / CLAUDE.md / uploads
pctx pull atlas --harness grok --dest ./out   # grok.com Project files (see docs/harnesses.md)
```

`pctx pull` uses `gh` or git auth for **private** repos. For GitHub HTTPS it
sends a Basic authorization extraHeader (x-access-token plus the PAT) via
`git -c http.https://github.com/.extraHeader=…` on clone **and** on
fetch/pull of an existing clone. The header is scoped to github.com; the
token is never sent to other hosts and never written to `.git/config` or
printed. CI can set `PCTX_GITHUB_TOKEN` (contents:read).

## Upgrades

Pin `framework_version` in `context.yaml`. Reinstall the CLI from a newer tag
and run `pctx compile && pctx install` again. Skills refresh; your markdown
stays yours.
