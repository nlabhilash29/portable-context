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

`base_url` for `openai` and `openai_compatible`: `--base-url` >
`OPENAI_BASE_URL` > `context.yaml` `providers.<name>.base_url`. Groq does
not read `OPENAI_BASE_URL`.

Provider, model, and `base_url` come from the CLI, environment variables, or
the instance `context.yaml` `providers:` block. There is no user-level
`providers.yaml`.

Prompts live in `prompts/*.md`. Swap models in config, not in code.
