"""Parse markdown + YAML frontmatter concept files."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

CONCEPT_DIRS = (
    "profile",
    "behavior",
    "projects",
    "decisions",
    "world",
    "lessons",
)

SKIP_NAMES = {
    "CORE.md",
    "README.md",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "LICENSE",
}

GENERATED_DIR_NAMES = {"render", "archive", "logs", "inbox", "transcripts"}


@dataclass
class Concept:
    path: Path
    meta: dict[str, Any]
    body: str
    raw: str

    @property
    def type(self) -> str:
        return str(self.meta.get("type") or "")

    @property
    def id(self) -> str:
        return str(self.meta.get("id") or "")

    @property
    def title(self) -> str:
        return str(self.meta.get("title") or self.id or self.path.stem)

    @property
    def status(self) -> str:
        return str(self.meta.get("status") or "active")

    @property
    def privacy(self) -> str:
        return str(self.meta.get("privacy") or "instance_only")


@dataclass
class Instance:
    root: Path
    config: dict[str, Any] = field(default_factory=dict)
    concepts: list[Concept] = field(default_factory=list)


def split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---"):
        return {}, text
    rest = text[3:]
    end = rest.find("\n---")
    if end == -1:
        return {}, text
    fm_raw = rest[:end]
    body = rest[end + 4 :].lstrip("\n")
    meta = yaml.safe_load(fm_raw) or {}
    if not isinstance(meta, dict):
        raise ValueError("frontmatter must be a YAML mapping")
    return _stringify_dates(meta), body


def _stringify_dates(obj: Any) -> Any:
    """YAML loads bare dates as datetime.date; JSON Schema expects strings."""
    if isinstance(obj, datetime):
        return obj.date().isoformat()
    if isinstance(obj, date):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: _stringify_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_stringify_dates(v) for v in obj]
    return obj


def dump_frontmatter(meta: dict[str, Any], body: str) -> str:
    dumped = yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).rstrip()
    body = body.rstrip() + "\n"
    return f"---\n{dumped}\n---\n\n{body}"


class ConceptParseError(ValueError):
    """YAML frontmatter could not be parsed. Names the file."""

    def __init__(self, path: Path, message: str):
        self.path = Path(path)
        super().__init__(f"{path}: {message}")


def parse_concept(path: Path, *, strict: bool = False) -> Concept | None:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        if strict:
            raise ConceptParseError(path, "could not read file") from None
        return None
    if not raw.startswith("---"):
        return None
    try:
        meta, body = split_frontmatter(raw)
    except (yaml.YAMLError, ValueError) as exc:
        if strict:
            raise ConceptParseError(path, f"YAML frontmatter is invalid: {exc}") from exc
        return None
    if "type" not in meta:
        return None
    return Concept(path=path, meta=meta, body=body, raw=raw)


def load_context_yaml(root: Path) -> dict[str, Any]:
    path = root / "context.yaml"
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a YAML mapping")
    return data


def iter_markdown_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*.md")):
        if any(part.startswith(".") and part != "." for part in path.relative_to(root).parts):
            # skip .git and other dot dirs; keep the file if it's not in a hidden dir
            rel_parts = path.relative_to(root).parts
            if any(p.startswith(".") for p in rel_parts[:-1]):
                continue
        files.append(path)
    return files


def is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def load_concepts(root: Path) -> list[Concept]:
    root = Path(root).expanduser().resolve()
    from portable_context.bundle import (
        bundle_is_ignored,
        bundle_is_safe,
        has_symlink_ancestor,
        is_denied_slug,
        is_loose_project_file,
        is_path_ignored,
        is_valid_folder_slug,
        owning_project_slug,
        project_slug_for,
    )

    concepts: list[Concept] = []
    for path in iter_markdown_files(root):
        rel = path.relative_to(root)
        if rel.name in SKIP_NAMES:
            continue
        if rel.parts and rel.parts[0] in GENERATED_DIR_NAMES:
            continue
        if path.is_symlink() or has_symlink_ancestor(root, path):
            try:
                resolved = path.resolve()
            except OSError:
                continue
            if not is_inside(resolved, root):
                print(
                    f"warning: skipping concept outside instance: {path} -> {resolved}",
                    file=sys.stderr,
                )
            continue
        resolved = path.resolve()
        if not is_inside(resolved, root):
            print(
                f"warning: skipping concept outside instance: {path} -> {resolved}",
                file=sys.stderr,
            )
            continue
        if is_loose_project_file(root, resolved):
            continue
        if is_path_ignored(root, resolved):
            continue
        slug = project_slug_for(root, resolved)
        if slug and not is_valid_folder_slug(slug):
            continue
        if slug and is_denied_slug(root, slug):
            continue
        if slug and not bundle_is_safe(root, slug):
            continue
        concept = parse_concept(path, strict=True)
        if not concept:
            continue
        slug = owning_project_slug(root, resolved, concept.meta)
        if slug and not is_valid_folder_slug(slug):
            continue
        if slug and is_denied_slug(root, slug):
            continue
        if slug and bundle_is_ignored(root, slug):
            continue
        if slug and not bundle_is_safe(root, slug):
            continue
        concepts.append(concept)
    return concepts


def iter_on_disk_concepts(root: Path) -> list[Concept]:
    """Every parseable concept file, including ignored, denied, and invalid-slug bundles.

    Used for inbox id collisions and supersede targets. Does not serve or export.
    """
    root = Path(root).expanduser().resolve()
    from portable_context.bundle import has_symlink_ancestor

    found: list[Concept] = []
    for path in iter_markdown_files(root):
        rel = path.relative_to(root)
        if rel.name in SKIP_NAMES:
            continue
        if rel.parts and rel.parts[0] in GENERATED_DIR_NAMES:
            continue
        if path.is_symlink() or has_symlink_ancestor(root, path):
            continue
        resolved = path.resolve()
        if not is_inside(resolved, root):
            continue
        concept = parse_concept(path, strict=False)
        if concept:
            found.append(concept)
    return found


def load_instance(root: Path) -> Instance:
    root = Path(root).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"instance path not found: {root}")
    return Instance(root=root, config=load_context_yaml(root), concepts=load_concepts(root))


def parse_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value)[:10]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


TYPE_DIR = {
    "fact": "profile",
    "preference": "profile",
    "behavior_rule": "behavior",
    "project": "projects",
    "decision": "decisions",
    "person": "world/people",
    "org": "world/orgs",
    "lesson": "lessons",
}


def _safe_id_segment(ident: str) -> str:
    slug = ident.replace("/", "-")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug).strip(".-")
    return slug or "untitled"


def _require_existing_bundle(instance_root: Path, slug: str) -> str:
    from portable_context.bundle import _require_folder_slug

    bundle = _require_folder_slug(slug)
    bdir = Path(instance_root) / "projects" / bundle
    if bdir.is_symlink() or not bdir.is_dir():
        raise ValueError(
            f"bundle projects/{bundle}/ doesn't exist; create it first "
            "(e.g. with `pctx import`)"
        )
    return bundle


def destination_for(meta: dict[str, Any], instance_root: Path) -> Path:
    type_name = str(meta.get("type") or "fact")
    folder = TYPE_DIR.get(type_name, "profile")
    ident = str(meta.get("id") or meta.get("title") or "untitled")
    slug = _safe_id_segment(ident)
    raw_project = str(meta.get("project") or "").strip()
    if type_name == "project":
        from portable_context.bundle import SLUG_PATTERN

        if not raw_project:
            raise ValueError(
                "type: project requires a valid project: slug "
                f"matching {SLUG_PATTERN}; never derived from id"
            )
        bundle = _require_existing_bundle(instance_root, raw_project)
        return instance_root / "projects" / bundle / "context.md"
    if raw_project:
        bundle = _require_existing_bundle(instance_root, raw_project)
        if type_name == "decision":
            return instance_root / "projects" / bundle / "decisions" / f"{slug}.md"
        return instance_root / "projects" / bundle / "knowledge" / f"{slug}.md"
    return instance_root / folder / f"{slug}.md"
