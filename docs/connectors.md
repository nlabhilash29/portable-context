# Remote MCP (streamable HTTP)

`pctx mcp --http` serves the **same**
per-project tools as stdio (`list_projects`, `get_project_context`,
`search_context` / `read_note` with `project`, `propose_update` into `inbox/`)
over streamable HTTP at `/mcp`.

Grok.com custom connectors and Claude custom connectors take a **remote HTTPS
URL**, not stdio. This repo does **not** ship a ChatGPT connector. Plan limits
apply on each surface. **Do not deploy this service without the captain's word.**
This repo ships a Dockerfile and `render.yaml`; it does not create a Render
service.

## Auth

HTTP requires the Authorization request header with scheme Bearer. The
shared value comes from `PCTX_MCP_TOKEN`, is compared in constant time
(SHA-256 + `hmac.compare_digest`), and the process **refuses to start** if
the variable is unset. `GET /health` is unauthenticated so a host health
check can probe the process.

OAuth is **not** implemented here. The official MCP Python SDK can do OAuth,
but that is a follow-up (dynamic client registration, issuer URLs, token
verification) rather than a small stdlib add-on. ChatGPT's documented custom
MCP auth options are **OAuth or none** — a static bearer header may not be
sent. Claude custom connectors can send an API key as a request header.
Grok custom MCP connectors accept a public URL and "any required
authentication" ([Connectors](https://docs.grok.com/grok/connectors)).

Until OAuth ships, treat the bearer token as the gate for Grok and Claude
header-based connectors. Do not point ChatGPT at this server.

Every tool response is scanned with `portable_context.scan` and **fails
closed**. `privacy.deny_projects` and `.pctxignore` paths are never served.

## Run locally

```bash
pip install "portable-context[mcp] @ git+https://github.com/nlabhilash29/portable-context@<ref>"
export PCTX_MCP_TOKEN="$(openssl rand -hex 32)"
export PCTX_PATH=~/.portable-context
pctx mcp --http --host 0.0.0.0 --port 8000
```

Endpoint: `http://127.0.0.1:8000/mcp`. Health: `GET /health`.

## Render (your account, not ours)

Nothing is hosted by the framework maintainers. Each forker deploys **their**
MCP server on **their** Render account.

[Deploy to Render](https://render.com/deploy?repo=https://github.com/nlabhilash29/portable-context)
uses `render.yaml`:

- `PCTX_MCP_TOKEN` — Render **generates** a random value (`generateValue`)
- `PCTX_REPO` — prompted: the forker's **private** instance `owner/name`
- `PCTX_GITHUB_TOKEN` — prompted: the forker's **read-only** GitHub token
  (`contents:read`) so the service can clone that instance
- `autoDeployTrigger: off` so pushes to this template do not redeploy every
  forker's service

Bind `0.0.0.0:$PORT`. The entrypoint clones the instance at boot because
Render's filesystem is ephemeral. Copy the generated token into Grok / Claude
connector settings (not ChatGPT). **Do not apply this blueprint from the
captain's machines without an explicit deploy order.**

## Cloudflare (not offered)

Cloudflare **Containers** can run a Python process in a Docker image, but it
is not a realistic one-click for this server:

- Requires a **Workers Paid** plan, Wrangler, a local Docker engine, and a
  Worker + Durable Object wrapper ([Containers](https://developers.cloudflare.com/containers/)).
- There is no Deploy-button + `render.yaml` equivalent; first deploy is a
  CLI image push, not a dashboard prompt for `PCTX_REPO`.
- Containers sleep after idle (`sleep_after`); this MCP server is a
  long-running streamable-HTTP process.

Leave Cloudflare out until there is a one-click path that matches Render.

## Connect

Replace `https://pctx-mcp.onrender.com` with the public HTTPS origin after a
future deploy. MCP path is `/mcp`.

### grok.com custom connectors

Verified: [Connectors](https://docs.grok.com/grok/connectors) (updated
2026-10-10). Custom MCP: grok.com/connectors → New Connector → Custom →
public MCP server URL + any required authentication. The server must be
reachable on the public internet (localhost is rejected; tunnel if it is
only local). Official docs say custom connectors are **available to all Grok
users**. Business and SuperGrok Business / Enterprise / Government have
admin-provisioned connectors
([connector management](https://docs.grok.com/grok/connector-management)).

**Uncertain:** whether a free vs paid *consumer* Grok plan differs in
practice from “all users”; pricing pages no longer list a Connectors row.
If a consumer plan cannot add a custom MCP connector, use the Grok Projects
upload route (`pctx pull <slug> --harness grok`) until that is confirmed.

1. Open [grok.com/connectors](https://grok.com/connectors).
2. New Connector → Custom.
3. URL: `https://<host>/mcp` (must be public HTTPS; `/mcp` streamable HTTP).
4. Auth: bearer / header as the dialog offers; value of `PCTX_MCP_TOKEN`.
5. Save, then enable the connector in the chat (and in a Grok Project if you
   also uploaded files). The model should call `propose_update` with `project`
   when something durable comes up; never secrets or PII.

Grok **Projects** (instructions + shared files) are a separate native render
target — see [harnesses.md](harnesses.md). They are not the MCP connector.

### Claude custom connectors

Verified: [Add a connector that isn't in the directory](https://claude.com/docs/connectors/custom/add-unlisted)
and [Get started with custom connectors using remote MCP](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).
Claude connects from Anthropic's infrastructure to a public **HTTPS port 443**
URL (custom ports such as `:8443` are refused). Free plans: one custom
connector; other plans allow more.

1. In claude.ai: **Search and tools** → **Connectors** → **Add custom connector**
   (or the Connectors directory → Add custom connector).
2. Server URL: `https://<host>/mcp` (HTTPS port **443** only; `:8443` is refused).
3. Auth: API key as a request header (scheme Bearer, value of
   `PCTX_MCP_TOKEN`; Claude stores it as the connector credential), or OAuth
   when that follow-up exists.
4. Enable the connector on the Project or chat. The MCP `instructions` tell
   the model to call `propose_update` with a `project` tag for durable
   decisions, preferences, and project facts — never secrets or PII.

Claude Code stdio (`pctx mcp` without `--http`) is unchanged — see [mcp.md](mcp.md).

### ChatGPT — no connector (upload route)

This repo does **not** ship a ChatGPT MCP connector. ChatGPT custom MCP is
plan-gated (Business / Enterprise/Edu) and documents **OAuth or none**, not a
static bearer header, so this server's `PCTX_MCP_TOKEN` gate would not match.

Use the manual upload route:

```bash
pctx pull <slug> --harness chatgpt-project --dest ./out
# Paste out/chatgpt-project/<slug>/instructions.txt
# Upload out/chatgpt-project/<slug>/files/
```

Write-back without MCP: `pctx inbox import session.txt --project <slug>`
(redacts, inbox only). One-time history: `pctx import --from export.zip`.

## Write-back

When a Claude or Grok connector is attached, the model's MCP `instructions`
tell it to call `propose_update` with a `project` tag (inbox only,
`destructiveHint: false`, `review: pending`). When MCP is not available
(ChatGPT / Grok Projects file uploads, a paste), use
`pctx inbox import <file> --project <slug>` for a conversation summary. That
path redacts and writes **only** `inbox/`. Scheduled `pctx sync` (daily by default) applies
**approved** proposals only.
