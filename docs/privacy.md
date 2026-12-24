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
5. **Compile gate** — `pctx compile` scans CORE.md, the ChatGPT paste file, and
   `.rulesync` rule content **before writing**. Any finding is a hard error
   (file:line, rule, redacted excerpt). It does not silently redact.
6. **Pre-commit** — instance template `.pre-commit-config.yaml` runs
   `pctx scan --path .` **after** you run `pre-commit install`.
   `git commit --no-verify` bypasses it.
7. **CI** — instance template `.github/workflows/privacy.yml` and this repo's
   `.github/workflows/privacy.yml` fail the job on findings. Push/PR CI is the
   always-on gate. Instance `pctx scan --path .` also refuses undeclared
   binaries (`.pdf` / archives / images / office docs) unless listed in
   `scanners/binary-allow.txt` (empty by default).
8. **Public-repo denylist** — `pctx scan --public` adds name/employer denylist
   terms and forbids `privacy: instance_only` under `examples/`. Emails and
   phones are already in the always-on rule set.

Replacements use `[REDACTED:<rule>]` (for example `[REDACTED:email]`).

`pctx install` is **global/user-scope only**. Named bundle
exports (`pctx pull atlas`, `pctx import`, native
`--harness` renders) run the same scanner and **refuse** on findings. MCP
(stdio and HTTP) scans every response and fails closed. `privacy.deny_projects`
hides slugs from pull, MCP, and the CORE index. Instance and bundle
`.pctxignore` files (gitignore syntax) skip matching paths in **serving and
rendering only** (`load_concepts`, MCP reads, `pctx pull`, dest export).
`scan_tree` / `pctx scan` **never** skip ignored paths — ignore is not a
public-gate bypass. Export, dest upload, HTTP MCP, and CORE index inclusion are allowed **only**
when normalized privacy (strip + casefold) is `public_ok`; any other value is
treated as `instance_only`. Imported bundles always write `privacy: instance_only`
(source frontmatter is ignored; opt in by setting `privacy: public_ok` in
`projects/<slug>/manifest.yaml`). Attached instance_only (or denied or ignored)
bundles are omitted from every dest/upload export (an omission note that names
no content is OK). Local stdio MCP may read instance_only bundles, including
attached ones. HTTP MCP refuses instance_only content unless
`PCTX_MCP_SERVE_INSTANCE_ONLY` is set, and `list_projects` over HTTP omits
non-exportable bundles unless that env is set. Any symlink in the instance
tree (or on dest write targets) makes compile, pull, render, MCP, import, and
scan refuse to operate. `pctx inbox import` redacts into
`inbox/` only.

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
- `AKIA…` / `ASIA…` access keys; `aws_secret_access_key` / `secret_access_key`
  followed by `=` and a 40-char value
- Stripe `sk_live_` / `rk_live_`, GitLab `glpat-`, npm `npm_`, Google OAuth
  `ya29.`
- Slack `xox[baprs]-`
- Google `AIza` + 35 `0-9A-Za-z_-`
- Groq `gsk_`, Hugging Face `hf_`, xAI `xai-` (long tokens)
- JWTs (`eyJ….….…`)
- PEM/PGP private keys from `BEGIN` through `END` (or EOF), including
  JSON-escaped `\n` bodies: RSA / EC / OPENSSH / DSA / ENCRYPTED PRIVATE KEY
  and PGP PRIVATE KEY BLOCK
- Assignments to `password` / `passwd` / `pwd` / `*_PASS` / `*_PWD` /
  `secret` / `secret key` / `api key` / `access key` / `auth token` /
  `*_token` / `access token` / `refresh token` / `api token` (spaces, `_`/`-`,
  or camelCase; any number of
  name segments: `DB_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `DJANGO_SECRET_KEY`,
  `SECRET_KEY`, `PGPASSWORD`, `client_secret`). JSON objects that quote the
  key and the value (including backslash-escaped quotes) and quoted multi-word
  values are included.   YAML block scalars (`|` / `>` / `|-` / `>-`) redact the
  indented block; same-indent dash sequences under a password key, and
  comment-only skipped continuation lines, are included.
  After a password assignment or a CLI `--password` / `--passwd` / `--pwd`
  flag, if any **credential-like** token appears later on the same physical
  line (including after `#`), the rest of that line is redacted from the
  leftover token — or from the start of the value when the value itself is
  credential-like — through end of line. Leftover classification strips
  leading and trailing non-alphanumerics and treats a 6–8 digit run bounded
  by non-alphanumerics as credential-like (4-digit years and ports stay
  clean). Comments, closers, quotes, and punctuation do not hide leftover
  secrets. The leftover span starts at the leftover token, not glued to a
  skipped value, so a second `redact()` is a no-op. The rest stays clean
  when it has only closers, Unicode whitespace, benign words, short numbers,
  non-credential `key=` / `key:` pairs, or `$VAR` / `${VAR}` refs. URL
  userinfo (the
  password between the colon after `://` and the `@`, including an empty
  username) is redacted.
  A JSON-escaped `\n` / `\r` / `\t` is a token boundary for prefix, OTP,
  assignment, and PAN rules. Overlapping redaction spans are merged (union).
  One oversized line windows other single-line rules; leftover credential
  starts and the line end still use the whole physical line. Multi-line
  rules still run on the full text.

  **Known limits** of leftover redaction: trailing keys and comments on the
  same line are over-redacted (accepted). A leftover prose passphrase with
  no digits and no mixed case is not credential-like. Unknown token formats
  are not detected.
- High-entropy values assigned to secret-like keys
- OTP / one-time / verification-code phrases, with up to five words between
  the keyword and 4–8 digits (`The OTP for your transaction is …`),
  digits-first forms, JSON otp keys with a 4–8 digit string, and underscore
  keys (`otp_code` / `login_otp`). Emphasis (`*` `_`) and backticks around the
  key or the digits still match.
- Luhn-valid card numbers (13–19 digit prefixes from every digit-group
  start, so a date or expiry before a PAN still redacts); case-insensitive PAN; Aadhaar / Aadhar
  (`number` / `No.` / `is` / `card`, and grouped 4-4-4)
- Phones including `+91`, optional trunk `0`, 3-3-4 groups, parenthesized
  NANP / `+1 (…)` / `+44 (0)…` grouped forms, international `+<cc>` E.164,
  and parenthesized / 5-5 groups. Digit lookarounds only;
  matches inside a UUID or a contiguous hex run of ≥16 characters that
  contains a–f are skipped
- Bank account labels (`Bank account:`, `Acct:`, `account number is`,
  `account_number`, quoted `accountNumber`) with 8+ digits
- Authorization Bearer / Basic tokens (header form and quoted JSON/Python
  keys with `:` or `=`); password-is prose; CLI password option flags
- Emails except `example.com` / `example.org` / `example.net`, `@2x.png`-style
  asset suffixes, local-part `git` remotes, and `user@host:` with **no
  whitespace** after the colon and a path-shaped first token (`/` or `~` or
  containing `/`). An address followed by a colon and a sentence is a finding.
- `privacy.deny_patterns_extra` from the instance `context.yaml`. Invalid
  regex or an unreadable `context.yaml` is a **hard error** (fail closed).
  Single-quote YAML strings that contain backslashes, for example
  `deny_patterns_extra: ['\bleak\b']`.

Password-assignment **skips** (only): YAML/JSON literals (`true` / `false` /
`null` / `[]` / `~` / …), placeholders (`<…>`, `${…}`, `***`), exact var refs
(`$NAME`, `${NAME}`, `$(cmd)`), case-sensitive shell PWD-equals only when the
value is path-like or a variable (`/` `~` `$` `.`); a colon-separated PWD
or PWD-equals with a non-path token is a finding. Env lookups
(`os.environ[…]`, `os.getenv(…)`, `process.env.X`, `req.body.password`,
`config.password`, and other **unquoted** identifier chains from `os` /
`process` / `env` / `config` / `settings` / `self` / `req` / `request` /
`cfg` / `ctx`, or a dotted chain followed by `(…)` / `[…]`). A second
quoted literal argument (for example `os.getenv` / `config.get` with a
fallback string) is a finding. Quoted dotted strings and unknown identifier
roots are findings. Type annotations (`str`, `string`,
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

- Rest-of-line leftover redaction over-redacts trailing keys and comments on
  that line. Prose passphrases without digits or mixed case are not treated
  as leftover credentials.
- Unknown token formats are not detected.
- Regex cannot recognise free-text personal names, street addresses, or
  confidential workplace prose. Bank accounts are detected only when labeled
  (`Bank account:`, `Acct:`, `account number is`) with 8+ digits.
- 10-digit phone/Aadhaar-shaped runs inside order ids, epoch milliseconds,
  UUIDs, and hex hashes ≥16 with a–f are skipped (some real numbers in those
  shapes will be missed).
- Full-tree `pctx scan` (and instance CI) fails on `.pdf` / `.zip` / archives /
  images (including `.heic` / `.heif` / `.tif` / `.webp` / `.bmp`) / office
  and iWork docs / `.sqlite` / `.db`, and on any file with a NUL byte in the
  first 8KB, unless the relative path is listed in
  `scanners/binary-allow.txt` (empty by default). Text inside those files is
  not extracted. UTF-16/32 BOM files stay text; UTF-16 without a BOM is
  treated as binary because of NULs.
- Pre-commit only runs after `pre-commit install` and can be bypassed with
  `--no-verify`. CI on push/PR is the always-on gate.

This document is the privacy reference. The deterministic scanner is
authoritative. Users should read inbox proposals before `pctx inbox apply`.

## What never belongs here

Secrets, financial identifiers, government IDs, real personal data, confidential
workplace material. The Jordan Vale tree is a **synthetic** persona at a
**fictional** company.
