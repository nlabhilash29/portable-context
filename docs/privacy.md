# Privacy

The public framework is forkable. Sample data is **fictional**. Do not open a
PR that contains your real CORE.md or profile.

Deterministic gates **block and redact the listed categories at every write
path**; anything outside them relies on review. That guarantee is code in
`portable_context.scan` (`redact()`, `scan_tree()`, `scan_proposal_text()`),
not an LLM prompt. The gate **fails closed**: a false positive the user can
rephrase beats a missed secret.

## Enforcement points

1. **Capture-time redaction** — `pctx hook enqueue` redacts the payload, then
   writes `inbox/raw/` (gitignored). Concurrent Stop/SessionEnd hooks use unique
   exclusive files.
2. **Distill pre/post redaction** — transcript text (and the transcript file
   name) is redacted before it is sent to the provider; LLM JSON is parsed
   first, then string fields are redacted so the structure stays valid.
3. **Proposal write** — `pctx inbox propose` and MCP `propose_update` **redact
   then write**. They do not reject; leftover findings are the apply gate's job.
4. **Apply gate** — `pctx inbox apply` re-runs the scanner and **refuses** on
   any finding (secrets or PII, including `deny_patterns_extra`). It does not
   write the concept. Updates overlay only fields present on the proposal;
   `created_at`, `generated`, `verified`, `privacy`, and `core` stay unless the
   proposal set them (`--core` / `--no-core` on the CLI).
5. **Pre-commit** — instance template `.pre-commit-config.yaml` runs
   `pctx scan --path .` **after** you run `pre-commit install`.
   `git commit --no-verify` bypasses it.
6. **CI** — instance template `.github/workflows/privacy.yml` and this repo's
   `.github/workflows/privacy.yml` fail the job on findings. Push/PR CI is the
   always-on gate.
7. **Public-repo denylist** — `pctx scan --public` adds name/employer denylist
   terms and forbids `privacy: instance_only` under `examples/`. Emails and
   phones are already in the always-on rule set.

Replacements use `[REDACTED:<rule>]` (for example `[REDACTED:email]`).

`pctx install` is **global/user-scope only**.

## Public denylist sources

`--public` loads, in order:

1. `scanners/public-denylist.txt` — **synthetic** example terms only
   (a fictional person name and employer token). This file is committed.
2. `scanners/public-denylist.local.txt` — real name / handle / employer terms.
   Gitignored; never commit it.
3. `PCTX_PUBLIC_DENYLIST` — newline- or comma-separated extra terms. CI reads
   this from a repository secret (`secrets.PCTX_PUBLIC_DENYLIST`).

The denylist files themselves are skipped when scanning.

## Detected categories

Always (tree scan, `redact()`, `scan_proposal_text()`):

- `sk-` / `sk-proj-` / `sk-svcacct-` long tokens
- `sk-ant-`
- GitHub `ghp_` / `gho_` / `ghu_` / `ghr_` / `ghs_` (36) and `github_pat_`
- `AKIA…` access keys; `aws_secret_access_key` / `secret_access_key` followed
  by `=` and a 40-char value
- Slack `xox[baprs]-`
- Google `AIza` + 35 `0-9A-Za-z_-`
- Groq `gsk_`, Hugging Face `hf_`, xAI `xai-` (long tokens)
- JWTs (`eyJ….….…`)
- PEM/PGP private keys from `BEGIN` through `END` (or EOF), including
  JSON-escaped `\n` bodies: RSA / EC / OPENSSH / DSA / ENCRYPTED PRIVATE KEY
  and PGP PRIVATE KEY BLOCK
- Assignments to `password` / `passwd` / `pwd` / `secret` / `secret key` /
  `api key` / `access key` / `auth token` (spaces or `_`/`-`; any number of
  name segments: `DB_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `DJANGO_SECRET_KEY`,
  `SECRET_KEY`, `PGPASSWORD`, `client_secret`). JSON objects that quote the
  key and the value (including backslash-escaped quotes) and quoted multi-word
  values are included. YAML block scalars (`|` / `>` / `|-` / `>-`) redact the
  indented block; same-indent dash sequences under a password key, and
  comment-only skipped continuation lines, are included. URL userinfo (the
  password between the colon after `://` and the `@`, including an empty
  username) is redacted.
  A JSON-escaped `\n` / `\r` / `\t` is a token boundary for prefix, OTP,
  assignment, and PAN rules. Overlapping redaction spans are merged (union).
  One oversized line windows single-line rules only; multi-line rules still
  run on the full text.
- High-entropy values assigned to secret-like keys
- OTP / one-time / verification-code phrases, with up to three short fillers
  (`is` / `was` / `for` / `login` / `code` / `sent` / `received` / …) before
  4–8 digits, and digits-first forms (4–8 digits within about four words
  before the OTP / verification / one-time phrase). Emphasis (`*` `_`) and
  backticks around the key or the digits still match.
- Luhn-valid card numbers; PAN; Aadhaar / Aadhar (`number` / `No.` / `is` /
  `card`, and grouped 4-4-4)
- Phones including `+91`, an optional leading trunk `0`, and parenthesized /
  5-5 groups. Digit lookarounds only; matches inside a UUID or a contiguous
  hex run of ≥16 characters that contains a–f are skipped
- Emails except `example.com` / `example.org` / `example.net`, `@2x.png`-style
  asset suffixes, local-part `git` remotes, and `user@host:` immediately
  followed by a non-space path that contains `/` or starts with `~`.
  An address followed by a colon and a sentence, or a colon at end of line,
  is a finding.
- `privacy.deny_patterns_extra` from the instance `context.yaml`. Invalid
  regex or an unreadable `context.yaml` is a **hard error** (fail closed).
  Single-quote YAML strings that contain backslashes, for example
  `deny_patterns_extra: ['\bleak\b']`.

Password-assignment **skips** (only): YAML/JSON literals (`true` / `false` /
`null` / `[]` / `~` / …), placeholders (`<…>`, `${…}`, `***`), exact var refs
(`$NAME`, `${NAME}`, `$(cmd)`), case-sensitive shell `PWD=`, env lookups
(`os.environ[…]`, `os.getenv(…)`, `process.env.X`, `req.body.password`,
`config.password`, and other **unquoted** identifier chains from `os` /
`process` / `env` / `config` / `settings` / `self` / `req` / `request` /
`cfg` / `ctx`, or a dotted chain followed by `(…)` / `[…]`). Quoted dotted
dotted strings and unknown identifier roots are findings. Type annotations (`str`, `string`,
`SecretStr`, `bytes`, `Optional[str]`) and the whole-value schema words
`required`, `optional`, `enabled`, `disabled`, `string`, `path`, `env`,
`file`, `redacted` are skipped.

Markdown emphasis and backticks around the key or value still match. A value
that is only markup is not treated as a placeholder. Empty same-line values
continue onto the next indented line after `:`, or the next line after `=`;
a nested YAML mapping under a password key (a `type: string` child) stays
clean. Unquoted values do not swallow a trailing quote, brace, bracket, or
comma. Proposal fields are redacted **before** YAML/JSON is serialised so
the output stays valid.

Ordinary English after a password key and a colon is a finding. Rephrase
(talk about not storing credentials without using that assignment shape).
A `$` plus mixed-case letters is not a `$NAME` ref.

`--public` extra (this repo):

- Denylist (sources above) on the whole public tree (denylist files skipped)
- `privacy: instance_only` forbidden under `examples/`

`inbox/raw/` is gitignored in the instance template so raw captures are never
committed.

## Limits (honest)

- Unknown token formats are not detected.
- Regex cannot recognise free-text personal names, street addresses, or
  confidential workplace prose. There is no labeled bank-account / `a/c`
  rule in this scanner.
- 10-digit phone/Aadhaar-shaped runs inside order ids, epoch milliseconds,
  UUIDs, and hex hashes ≥16 with a–f are skipped (some real numbers in those
  shapes will be missed).
- Pre-commit only runs after `pre-commit install` and can be bypassed with
  `--no-verify`. CI on push/PR is the always-on gate.

This document is the privacy reference. The deterministic scanner is
authoritative. Users should read inbox proposals before `pctx inbox apply`.

## What never belongs here

Secrets, financial identifiers, government IDs, real personal data, confidential
workplace material. The Jordan Vale tree is a **synthetic** persona at a
**fictional** company.
