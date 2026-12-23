# Bring your own key

The public framework contains **zero API keys**, no default vendor account, and
no paid proxy. Distill (and any future merge-suggest) uses **your** key or
does not run.

`pctx pull`, `compile`, `install`, `scan`, `init`, and `inbox apply` make
**zero** LLM calls.

## Resolution order

1. CLI `--provider`
2. Env `PCTX_PROVIDER`
3. Instance `context.yaml` → `providers.default`
4. Built-in default: `anthropic`

Missing key → **non-zero exit** that names the env var. No fallback key.

| Provider | Env | Base URL |
| --- | --- | --- |
| `openai` | `OPENAI_API_KEY` | default OpenAI or `OPENAI_BASE_URL` |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic |
| `gemini` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | Google |
| `groq` | `GROQ_API_KEY` | Groq OpenAI-compatible |
| `openai_compatible` | `PCTX_API_KEY` (optional) | **required** `--base-url` / `OPENAI_BASE_URL` / config (Ollama, LM Studio, vLLM, llama.cpp) |

Optional `~/.config/portable-context/providers.yaml` may list `provider`, `model`,
`base_url`. It **must not** list keys (the CLI refuses to load the file if it
looks like it does).

Prompts live in `prompts/*.md`. Swap models in config, not in code.
