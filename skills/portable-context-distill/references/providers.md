# BYOK providers

Keys stay in the environment. Provider and model come from the CLI, env (`PCTX_PROVIDER`, `PCTX_MODEL`), or the instance `context.yaml` `providers:` block. There is no `~/.config/portable-context/providers.yaml`.

`base_url` for `openai` and `openai_compatible` (flag beats env beats yaml):

1. `--base-url`
2. `OPENAI_BASE_URL`
3. `context.yaml` `providers.<name>.base_url`

Groq / Anthropic / Gemini do not read `OPENAI_BASE_URL`.

```bash
export PCTX_PROVIDER=openai          # or anthropic, gemini, groq, openai_compatible
export OPENAI_API_KEY   # set in the environment; do not commit the value
# local:
export OPENAI_BASE_URL=http://127.0.0.1:11434/v1
pctx distill --provider openai_compatible --path ./transcripts
```
