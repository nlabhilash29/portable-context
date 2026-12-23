---
name: portable-context-privacy-review
description: Review an inbox proposal or markdown file against the Portable Context deny-list (secrets, IDs, financial data, confidential marks) before apply. Use before pctx inbox apply, or when the user asks whether a memory is safe to store. Regex scan works without an LLM.
---

# Portable Context (privacy review)

Authoritative rules live in [docs/privacy.md](../../docs/privacy.md): Portable
Context does not store secrets or PII; enforcement is deterministic
(`redact()` / `pctx scan`), not this skill. This skill is a **non-authoritative**
checklist for humans and agents. Always re-run the scanner.

Capture, distill, and `inbox propose` / MCP `propose_update` **redact then
write**. `pctx inbox apply` **refuses** on any leftover finding. Review proposals
before apply.

## When to use

- Before `pctx inbox apply`
- When a distill batch just wrote `inbox/*.md`
- When the user asks "is this safe to store?"

## Automated scan (no LLM)

```bash
pctx scan --path PATH/TO/FILE_OR_TREE
pctx scan --public          # public framework clone: stricter
```

`--public` extra: name/employer denylist on the whole public tree (skip
`scanners/public-denylist*.txt`). Committed denylist terms are synthetic;
real terms come from `public-denylist.local.txt` or `PCTX_PUBLIC_DENYLIST`.
`privacy: instance_only` is forbidden under `examples/`. Emails and phones
are always-on.

A finding → **do not apply**. Redact or delete the proposal.

## Manual checklist

Block (never store, either repo):

- Secrets, API keys (`sk-…`, `ghp_`, `AKIA…`), tokens, passwords, OTPs
- Private keys, JWT-looking strings, `.env` values
- Luhn-valid cards; labeled PAN/Aadhaar (regex). Unlabeled bank/`a/c` numbers,
  passport, and SSN are review-only — the scanner does not match them.

Public framework extra:

- Real personal data in `examples/` (the sample must stay fictional)
- `privacy: instance_only` under `examples/`

When reviewing a **private** instance, still block secrets/IDs. Confidential workplace material the user did not explicitly keep should stay out.

## Verdict

- **Pass** — `pctx inbox apply PATH`
- **Redact** — edit the inbox file, re-scan, then apply
- **Reject** — leave in inbox or delete; do not apply

See [references/checklist.md](references/checklist.md).
