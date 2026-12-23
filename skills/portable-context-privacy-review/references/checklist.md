# Privacy checklist (on demand)

## Always deny

- `sk-` / `sk-ant-` / `ghp_` / `github_pat_` / `AKIA` / `xox` / `AIza` prefixes with long tokens
- `-----BEGIN … PRIVATE KEY-----`
- OTP-style phrases plus a numeric code
- PAN-shaped IDs (five letters, four digits, one letter), Aadhaar labeled 4-4-4 groups, Luhn-valid card numbers

## Public examples

- Fictional personas only (see `examples/jordan-vale`)
- No real names, employers, customers, or personal emails
- `privacy:` must be `public_ok` or `redacted`, never `instance_only`

## Apply

`pctx inbox apply` re-runs the scanner and refuses on hits. See
[docs/privacy.md](../../../docs/privacy.md) for the full guarantee (redaction
vs refuse, rule categories, and limits).
