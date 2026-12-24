---
name: portable-context-writeback
description: Capture durable preferences, decisions, and project-state updates at the end of a session (or when the user says remember this). Writes inbox proposals only — never commits to main. Use after a session that produced a standing rule, preference, or project status change.
---

# Portable Context (write-back)

Harnesses **never** commit directly to the instance `main` branch. They write **inbox proposals**.

## When to use

- End of a session that produced a durable preference, standing rule, or decision
- The user says "remember this", "save that as a rule", or "update the project"
- After `/compact` if a preference would otherwise be lost
- Invoked by a Stop / SessionEnd hook that only **enqueued** a raw payload — this skill does the extraction

## What to extract (0–3 items)

Prefer **reusable** items:

| Keep | Skip |
| --- | --- |
| Standing process ("prototype before abstract debate") | One-off task status already in the issue tracker |
| Writing / review preferences | Secrets, OTPs, keys, card numbers, government IDs |
| Project **goal / next step / blocker** (short) | Confidential customer or employer specifics the user did not opt in |
| Dated decisions with alternatives rejected | Raw transcripts |

Each item is **one idea**.

## Privacy checklist (required)

Before writing a file, refuse or redact if the draft contains:

- API keys, tokens, passwords, OTPs, private keys, `.env` values
- Bank/card numbers, government IDs
- Anything the user marked private or "don't store"

When unsure, set `privacy: instance_only` and `status: draft`.

## How to write

Preferred:

```bash
pctx inbox propose \
  --type preference \
  --id pref.example.slug \
  --title "Short title" \
  --harness cursor \
  --body "One idea, short. Scope: always vs this-task-type."
```

If the CLI is not installed, write markdown into `$PCTX_HOME/inbox/YYYY-MM-DDTHHMM-harness.md` with YAML frontmatter:

```yaml
---
action: add
harness: cursor
session_id: ""
type: preference
id: pref.example.slug
title: Short title
status: draft
confidence: medium
privacy: instance_only
generated: true
verified: false
---

Body.
```

`action` is `add` | `update` | `supersede`. For supersede, set `supersedes: [old-id]`.

## Do not

- Do not `git commit` or `git push`
- Do not edit `CORE.md` by hand
- Do not overwrite `profile/` directly — `pctx inbox apply` is the merge gate
- Do not run `pctx distill` from this skill (that is a batch BYOK job)

Tell the user the inbox path and remind them: `pctx inbox apply PATH`.
