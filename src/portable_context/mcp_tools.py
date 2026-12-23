"""Read-mostly instance tools used by `pctx mcp`. No network. Directly testable."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from portable_context.compile import compile_instance
from portable_context.concept import (
    GENERATED_DIR_NAMES,
    SKIP_NAMES,
    is_inside,
    iter_markdown_files,
    load_concepts,
    load_instance,
)
from portable_context.inbox import _find_by_id, propose
from portable_context.schema import validate_frontmatter

SEARCH_CAP = 20


def _core_stale(root: Path) -> bool:
    core = root / "CORE.md"
    if not core.is_file():
        return True
    mtime = core.stat().st_mtime
    for path in iter_markdown_files(root):
        rel = path.relative_to(root)
        if rel.name in SKIP_NAMES:
            continue
        if rel.parts and rel.parts[0] in GENERATED_DIR_NAMES:
            continue
        if path.stat().st_mtime > mtime:
            return True
    return False


def _observations(body: str) -> str:
    lines: list[str] = []
    in_obs = False
    for line in body.splitlines():
        heading = line.strip().lower()
        if heading == "## observations":
            in_obs = True
            continue
        if heading.startswith("## "):
            in_obs = False
            continue
        if in_obs:
            lines.append(line)
    return "\n".join(lines)


def get_core(instance_root: Path) -> str:
    """Return compiled CORE.md, compiling first if it is missing or stale."""
    root = Path(instance_root).expanduser().resolve()
    if _core_stale(root):
        compile_instance(root)
    return (root / "CORE.md").read_text(encoding="utf-8")


def search_context(instance_root: Path, query: str, *, limit: int = SEARCH_CAP) -> list[dict[str, Any]]:
    """Case-insensitive search over titles, tags, and Observations. Capped."""
    root = Path(instance_root).expanduser().resolve()
    needle = (query or "").strip().lower()
    if not needle:
        return []
    cap = max(1, min(int(limit), SEARCH_CAP))
    hits: list[dict[str, Any]] = []
    for concept in load_instance(root).concepts:
        tags = " ".join(str(t) for t in (concept.meta.get("tags") or []))
        obs = _observations(concept.body)
        hay = " ".join([concept.title, concept.id, str(concept.meta.get("permalink") or ""), tags, obs])
        if needle not in hay.lower():
            continue
        snippet_src = obs.strip() or " ".join(
            line.strip() for line in concept.body.splitlines() if line.strip() and not line.startswith("#")
        )
        snippet = snippet_src.replace("\n", " ")[:240]
        hits.append(
            {
                "permalink": concept.meta.get("permalink") or concept.id,
                "title": concept.title,
                "id": concept.id,
                "snippet": snippet,
            }
        )
        if len(hits) >= cap:
            break
    return hits


_BLOCKED_NOTE_NAMES = {".env", "context.yaml"}
_BLOCKED_NOTE_PREFIXES = (".git/", "inbox/raw/")


def _blocked_note_path(rel: str) -> bool:
    lowered = rel.replace("\\", "/").lstrip("./")
    name = Path(lowered).name
    if name in _BLOCKED_NOTE_NAMES or name.startswith(".env"):
        return True
    return any(lowered == p.rstrip("/") or lowered.startswith(p) for p in _BLOCKED_NOTE_PREFIXES)


def read_note(instance_root: Path, permalink: str) -> str:
    """Read a parsed concept by id, permalink, or exact concept-file path."""
    root = Path(instance_root).expanduser().resolve()
    token = (permalink or "").strip()
    if not token:
        raise ValueError("permalink is required")
    if _blocked_note_path(token):
        raise PermissionError(f"refusing to read {token!r}")

    concepts = load_concepts(root)
    for concept in concepts:
        path = concept.path.resolve()
        if not is_inside(path, root):
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        if str(concept.meta.get("permalink") or "") == token or concept.id == token:
            return concept.raw
        if token in {rel, str(path)}:
            return concept.raw

    candidate = Path(token)
    try:
        path = candidate.resolve() if candidate.is_absolute() else (root / token).resolve()
    except OSError as exc:
        raise FileNotFoundError(f"no note with permalink {token!r}") from exc
    if not is_inside(path, root):
        raise PermissionError("refusing path outside the instance")
    rel = str(path.relative_to(root)).replace("\\", "/")
    if _blocked_note_path(rel) or _blocked_note_path(path.name):
        raise PermissionError(f"refusing to read {token!r}")
    for concept in concepts:
        if concept.path.resolve() == path:
            return concept.raw
    raise FileNotFoundError(f"no note with permalink {token!r}")


def propose_update(
    instance_root: Path,
    *,
    type: str,
    id: str,
    title: str,
    body: str,
    harness: str = "mcp",
) -> Path:
    """Write a schema-valid inbox proposal. Secrets/PII are redacted at write. Never applies."""
    root = Path(instance_root).expanduser().resolve()
    meta = {
        "action": "add",
        "harness": "manual" if harness == "mcp" else harness,
        "type": type,
        "id": id,
        "title": title,
    }
    if _find_by_id(root, id) is None:
        meta["status"] = "draft"
        meta["privacy"] = "instance_only"
        meta["generated"] = True
        meta["verified"] = False
    errors = validate_frontmatter(meta, inbox=True)
    if errors:
        raise ValueError("inbox schema validation failed:\n" + "\n".join(errors))
    return propose(
        root,
        meta={k: v for k, v in meta.items() if k not in {"action", "harness"}},
        body=body,
        harness=meta["harness"],
        action="add",
    )
