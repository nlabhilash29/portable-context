# BYOK providers

Keys stay in the environment. Provider, model, and `base_url` come from the CLI, env (`PCTX_PROVIDER`, `PCTX_MODEL`, `OPENAI_BASE_URL`), or the instance `context.yaml` `providers:` block. There is no `~/.config/portable-context/providers.yaml`.

```bash
export PCTX_PROVIDER=openai          # or anthropic, gemini, groq, openai_compatible
export OPENAI_API_KEY   # set in the environment; do not commit the value
# local:
export OPENAI_BASE_URL=http://127.0.0.1:11434/v1
pctx distill --provider openai_compatible --path ./transcripts
```
