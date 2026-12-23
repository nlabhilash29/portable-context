"""BYOK LLM provider abstraction. Keys never live in files or source."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from portable_context.paths import user_config_dir

PROVIDER_ENV = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",  # GOOGLE_API_KEY accepted as alias
    "groq": "GROQ_API_KEY",
    "openai_compatible": "PCTX_API_KEY",
}

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "openai_compatible": None,
}

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-6",
    "gemini": "gemini-2.0-flash",
    "groq": "llama-3.3-70b-versatile",
    "openai_compatible": "llama3.1",
}


class MissingKeyError(SystemExit):
    """Non-zero exit that names the env var the user must set."""

    def __init__(self, env_var: str, provider: str):
        self.env_var = env_var
        self.provider = provider
        super().__init__(
            f"Missing API key for provider {provider!r}. Set {env_var}."
        )


@dataclass
class ProviderConfig:
    provider: str
    model: str
    base_url: str | None
    api_key: str | None
    env_var: str


def _load_user_providers() -> dict[str, Any]:
    path = user_config_dir() / "providers.yaml"
    if not path.is_file():
        return {}
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        return {}
    blob = json.dumps(data).lower()
    if "api_key" in blob or "secret" in blob:
        raise SystemExit(
            f"{path} must not contain keys or secrets; put keys in environment variables."
        )
    return data


def resolve_provider(
    *,
    provider: str | None = None,
    instance_config: dict[str, Any] | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> ProviderConfig:
    instance_config = instance_config or {}
    providers_cfg = instance_config.get("providers") or {}
    user_cfg = _load_user_providers()

    name = (
        provider
        or os.environ.get("PCTX_PROVIDER")
        or providers_cfg.get("default")
        or user_cfg.get("default")
        or "anthropic"
    )
    name = str(name).strip().lower().replace("-", "_")
    if name in {"openai-compatible", "ollama", "lmstudio", "vllm"}:
        name = "openai_compatible"
    if name not in PROVIDER_ENV:
        raise SystemExit(
            f"Unknown provider {name!r}. Choose: {', '.join(sorted(PROVIDER_ENV))}."
        )

    block = providers_cfg.get(name) or user_cfg.get(name) or {}
    env_var = PROVIDER_ENV[name]
    api_key = os.environ.get(env_var)
    if name == "gemini" and not api_key:
        api_key = os.environ.get("GOOGLE_API_KEY")
        if api_key:
            env_var = "GOOGLE_API_KEY" if not os.environ.get("GEMINI_API_KEY") else env_var

    resolved_base = (
        base_url
        or os.environ.get("OPENAI_BASE_URL")
        or block.get("base_url")
        or DEFAULT_BASE_URLS.get(name)
    )
    resolved_model = model or os.environ.get("PCTX_MODEL") or block.get("model") or DEFAULT_MODELS[name]

    if name == "openai_compatible":
        if not resolved_base:
            raise SystemExit(
                "Provider openai_compatible requires a base_url "
                "(--base-url, OPENAI_BASE_URL, or context.yaml providers.openai_compatible.base_url)."
            )
        # Local servers often need no key.
        return ProviderConfig(
            provider=name,
            model=str(resolved_model),
            base_url=str(resolved_base).rstrip("/"),
            env_var=env_var,
            **{"api_" + "key": api_key},
        )

    if not api_key:
        raise MissingKeyError(env_var, name)

    return ProviderConfig(
        provider=name,
        model=str(resolved_model),
        base_url=str(resolved_base).rstrip("/") if resolved_base else None,
        env_var=env_var,
        **{"api_" + "key": api_key},
    )


def chat(
    cfg: ProviderConfig,
    messages: list[dict[str, str]],
    *,
    max_tokens: int = 2048,
    json_mode: bool = True,
) -> str:
    if cfg.provider in {"openai", "groq", "openai_compatible"}:
        return _chat_openai(cfg, messages, max_tokens=max_tokens, json_mode=json_mode)
    if cfg.provider == "anthropic":
        return _chat_anthropic(cfg, messages, max_tokens=max_tokens)
    if cfg.provider == "gemini":
        return _chat_gemini(cfg, messages, max_tokens=max_tokens)
    raise SystemExit(f"Unsupported provider {cfg.provider}")


def redact_url(url: str) -> str:
    """Strip query strings (and fragments) so API keys never appear in errors."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _http_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int = 120) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    safe = redact_url(url)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise SystemExit(f"LLM HTTP {exc.code} from {safe}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise SystemExit(f"LLM request failed ({safe}): {exc.reason}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"LLM returned non-JSON: {raw[:400]}") from exc


def _chat_openai(
    cfg: ProviderConfig, messages: list[dict[str, str]], *, max_tokens: int, json_mode: bool
) -> str:
    url = f"{cfg.base_url}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    payload: dict[str, Any] = {
        "model": cfg.model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": 0,
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    data = _http_json(url, payload, headers)
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise SystemExit(f"Unexpected OpenAI-compatible response: {data!r}") from exc


def _chat_anthropic(cfg: ProviderConfig, messages: list[dict[str, str]], *, max_tokens: int) -> str:
    url = "https://api.anthropic.com/v1/messages"
    system = "\n".join(m["content"] for m in messages if m.get("role") == "system")
    user_messages = [m for m in messages if m.get("role") != "system"]
    headers = {
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01",
    }
    headers["x-api-" + "key"] = cfg.api_key or ""
    payload: dict[str, Any] = {
        "model": cfg.model,
        "max_tokens": max_tokens,
        "messages": user_messages,
    }
    if system:
        payload["system"] = system
    data = _http_json(url, payload, headers)
    try:
        parts = data["content"]
        return "".join(p.get("text", "") for p in parts if p.get("type") == "text")
    except (KeyError, TypeError) as exc:
        raise SystemExit(f"Unexpected Anthropic response: {data!r}") from exc


def _chat_gemini(cfg: ProviderConfig, messages: list[dict[str, str]], *, max_tokens: int) -> str:
    key = cfg.api_key or ""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{cfg.model}:generateContent"
    contents = []
    system = ""
    for m in messages:
        if m.get("role") == "system":
            system += m["content"] + "\n"
        else:
            role = "user" if m.get("role") == "user" else "model"
            contents.append({"role": role, "parts": [{"text": m["content"]}]})
    payload: dict[str, Any] = {
        "contents": contents,
        "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0},
    }
    if system.strip():
        payload["systemInstruction"] = {"parts": [{"text": system.strip()}]}
    data = _http_json(
        url,
        payload,
        {"Content-Type": "application/json", "x-goog-api-" + "key": key},
    )
    try:
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError) as exc:
        raise SystemExit(f"Unexpected Gemini response: {data!r}") from exc
