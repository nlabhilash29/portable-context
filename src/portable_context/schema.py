"""JSON Schema helpers for concept and inbox frontmatter."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator

from portable_context.paths import data_path


@lru_cache(maxsize=8)
def _load_schema(name: str) -> dict[str, Any]:
    path = data_path("schema", name)
    return json.loads(path.read_text(encoding="utf-8"))


def concept_schema() -> dict[str, Any]:
    return _load_schema("portable-context.schema.json")


def inbox_schema() -> dict[str, Any]:
    return _load_schema("inbox.schema.json")


def schema_version() -> str:
    path = data_path("schema", "VERSION")
    return path.read_text(encoding="utf-8").strip()


def validate_frontmatter(meta: dict[str, Any], *, inbox: bool = False) -> list[str]:
    schema = inbox_schema() if inbox else concept_schema()
    validator = Draft202012Validator(schema)
    return [
        f"{'/'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in validator.iter_errors(meta)
    ]
