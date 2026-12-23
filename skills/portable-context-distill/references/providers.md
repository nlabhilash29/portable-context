# BYOK providers

Keys stay in the environment. `~/.config/portable-context/providers.yaml` may list `provider`, `model`, and `base_url` but **must not** list keys.

```bash
export PCTX_PROVIDER=openai          # or anthropic, gemini, groq, openai_compatible
export OPENAI_API_KEY   # set in the environment; do not commit the value
# local:
export OPENAI_BASE_URL=http://127.0.0.1:11434/v1
pctx distill --provider openai_compatible --path ./transcripts
```
