# Fork and go

This repository is the **framework** (schema, CLI, skills, scanners). Your
facts live in a **separate private instance**.

Do **not** template-fork this repo and fill `examples/` with real data.

## 1. Install the CLI

```bash
# from a clone of this repository
uv tool install .
# or
pipx install .
```

## 2. Create a private instance

```bash
pctx init --repo YOU/my-context
# local files land in ~/.portable-context
# then: gh repo create YOU/my-context --private --source ~/.portable-context --push
```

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
pctx pull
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
