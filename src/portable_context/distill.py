"""BYOK transcript distillation → inbox proposals."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from portable_context.concept import load_context_yaml
from portable_context.concept import split_frontmatter
from portable_context.inbox import _find_by_id, propose
from portable_context.paths import data_path
from portable_context.providers import chat, resolve_provider
from portable_context.scan import load_extra_patterns, redact, redact_data
from portable_context.schema import validate_frontmatter

JSON_FENCE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.I)


def load_prompt() -> str:
    path = data_path("prompts", "distill.md")
    return path.read_text(encoding="utf-8")


def extract_json(text: str) -> Any:
    text = text.strip()
    if not text:
        raise ValueError("empty LLM response")
    candidates = [text]
    fence = JSON_FENCE.search(text)
    if fence:
        candidates.insert(0, fence.group(1).strip())
    # Sometimes models wrap an array in {"items": [...]}
    errors: list[str] = []
    for cand in candidates:
        try:
            return json.loads(cand)
        except json.JSONDecodeError as exc:
            errors.append(str(exc))
    raise ValueError("could not parse JSON from LLM response: " + "; ".join(errors))


def _as_items(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("items", "concepts", "proposals", "memories"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
        if "type" in data:
            return [data]
    raise ValueError(f"LLM JSON must be an object list, got {type(data).__name__}")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:60] or "untitled"


def distill_path(
    transcripts: Path,
    instance_root: Path,
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> list[Path]:
    from portable_context.bundle import refuse_symlinks

    instance_root = Path(instance_root).expanduser()
    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    transcripts = Path(transcripts).expanduser()
    files: list[Path]
    if transcripts.is_dir():
        files = sorted(p for p in transcripts.rglob("*") if p.suffix.lower() in {".md", ".txt", ".jsonl"})
    elif transcripts.is_file():
        files = [transcripts]
    else:
        raise FileNotFoundError(f"transcript path not found: {transcripts}")
    if not files:
        raise SystemExit(f"no transcript files under {transcripts}")

    cfg = load_context_yaml(instance_root)
    pcfg = resolve_provider(
        provider=provider, instance_config=cfg, model=model, base_url=base_url
    )
    prompt = load_prompt()
    extra = load_extra_patterns(instance_root)
    written: list[Path] = []
    for path in files:
        text = redact(path.read_text(encoding="utf-8"), extra=extra)
        safe_name = redact(path.name, extra=extra)
        messages = [
            {"role": "system", "content": prompt},
            {
                "role": "user",
                "content": f"Transcript file: {safe_name}\n\n{text}",
            },
        ]
        raw = chat(pcfg, messages, json_mode=True)
        data = extract_json(raw)
        items = redact_data(_as_items(data), extra=extra)
        for item in items:
            body = str(item.get("body") or "").strip()
            ident = str(item.get("id") or "")
            existing = _find_by_id(instance_root, ident) if ident else None
            meta: dict[str, Any] = {
                "id": ident,
                "source_span": item.get("source_span") or "",
                "privacy_guess": item.get("privacy_guess") or "",
                "sources": [
                    {
                        "kind": "transcript",
                        "harness": "distill",
                        "ref": str(safe_name),
                    }
                ],
            }
            if existing is None:
                title = str(item.get("title") or "Untitled")
                if not ident:
                    ident = f"distill.{_slug(title)}"
                    meta["id"] = ident
                meta["type"] = item.get("type") or "lesson"
                meta["title"] = title
                meta["confidence"] = item.get("confidence") or "medium"
                guess = item.get("privacy_guess") or item.get("privacy") or "instance_only"
                if guess not in {"public_ok", "instance_only", "redacted"}:
                    guess = "instance_only"
                meta["privacy"] = guess
                meta["generated"] = True
                meta["verified"] = False
                meta["status"] = "draft"
                propose_body = body or title
            else:
                old_meta, _old_body = split_frontmatter(existing.read_text(encoding="utf-8"))
                meta["type"] = item.get("type") or old_meta.get("type") or "lesson"
                if item.get("title"):
                    meta["title"] = item["title"]
                if item.get("confidence"):
                    meta["confidence"] = item["confidence"]
                propose_body = body
            if "core" in item:
                meta["core"] = bool(item.get("core"))
            action = "add" if existing is None else "update"
            errs = validate_frontmatter({**meta, "action": action, "harness": "distill"}, inbox=True)
            if errs:
                print(
                    f"distill: skipping invalid item {ident!r}: " + "; ".join(errs),
                    file=sys.stderr,
                )
                continue
            written.append(
                propose(
                    instance_root,
                    meta=meta,
                    body=propose_body,
                    harness="distill",
                    session_id=safe_name,
                    action=action,
                )
            )
    return written
