"""Read-mostly instance tools used by `pctx mcp`. No network. Directly testable."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from portable_context.bundle import (
    is_denied_slug,
    is_exportable,
    is_path_ignored,
    knowledge_index,
    list_project_slugs,
    load_manifest,
    project_slug_for,
    refuse_symlinks,
    render_bundle_markdown,
    safe_read_bundle_file,
    visible_attach,
)

INSTANCE_ONLY_HTTP_ENV = "PCTX_MCP_SERVE_INSTANCE_ONLY"


def _http_serves_instance_only() -> bool:
    return os.environ.get(INSTANCE_ONLY_HTTP_ENV, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _refuse_instance_only(http: bool, privacy: str) -> bool:
    return bool(http) and not is_exportable(privacy) and not _http_serves_instance_only()
from portable_context.compile import compile_instance
from portable_context.concept import (
    GENERATED_DIR_NAMES,
    SKIP_NAMES,
    Concept,
    is_inside,
    iter_markdown_files,
    load_concepts,
    load_instance,
)
from portable_context.inbox import _find_by_id, propose
from portable_context.scan import findings_from_text, load_extra_patterns
from portable_context.schema import validate_frontmatter

SEARCH_CAP = 20


def scan_payload(instance_root: Path, label: str, value: Any) -> Any:
    """Fail closed: every MCP response is scanned before it leaves the process."""
    root = Path(instance_root).expanduser().resolve()
    extra = load_extra_patterns(root)
    if isinstance(value, (dict, list)):
        text = json.dumps(value, default=str)
    else:
        text = str(value)
    findings = findings_from_text(Path(label), text, extra=extra)
    if findings:
        raise PermissionError(
            "privacy scan failed; refuse to serve:\n" + "\n".join(f.format() for f in findings)
        )
    return value


def _allowed_slugs(
    root: Path,
    project: str | None,
    *,
    allow_cross_project: bool,
    http: bool = False,
) -> set[str] | None:
    """None means shared-core only. A set means those bundle slugs plus core."""
    if allow_cross_project:
        slugs = set(list_project_slugs(root))
        if http and not _http_serves_instance_only():
            slugs = {s for s in slugs if is_exportable(load_manifest(root, s))}
        return slugs
    if not project:
        return None
    if is_denied_slug(root, project):
        raise PermissionError(f"project {project!r} is denied")
    if project not in list_project_slugs(root, include_denied=True):
        raise FileNotFoundError(f"unknown project {project!r}")
    if _refuse_instance_only(http, load_manifest(root, project).privacy):
        raise PermissionError(
            f"project {project!r} is instance_only; HTTP MCP refuses it unless "
            f"{INSTANCE_ONLY_HTTP_ENV} is set"
        )
    allowed = {project}
    for extra in visible_attach(root, list(load_manifest(root, project).attach)):
        if _refuse_instance_only(http, load_manifest(root, extra).privacy):
            continue
        allowed.add(extra)
    return allowed


def _concept_visible(root: Path, concept: Concept, allowed: set[str] | None) -> bool:
    slug = project_slug_for(root, concept.path)
    if slug is None:
        return True
    if allowed is None:
        return False
    return slug in allowed


def list_projects(instance_root: Path, *, http: bool = False) -> list[dict[str, Any]]:
    root = Path(instance_root).expanduser().resolve()
    refuse_symlinks(root)
    out: list[dict[str, Any]] = []
    for slug in list_project_slugs(root):
        manifest = load_manifest(root, slug)
        if http and not _http_serves_instance_only() and not is_exportable(manifest):
            continue
        attach = visible_attach(root, list(manifest.attach))
        if http and not _http_serves_instance_only():
            attach = [a for a in attach if is_exportable(load_manifest(root, a))]
        out.append(
            {
                "slug": slug,
                "title": manifest.title,
                "privacy": manifest.privacy,
                "attach": attach,
            }
        )
    return out


def get_project_context(
    instance_root: Path, project: str, *, http: bool = False
) -> dict[str, Any]:
    root = Path(instance_root).expanduser().resolve()
    refuse_symlinks(root)
    if _core_stale(root):
        compile_instance(root)
    if is_denied_slug(root, project):
        raise PermissionError(f"project {project!r} is denied")
    if project not in list_project_slugs(root, include_denied=True):
        raise FileNotFoundError(f"unknown project {project!r}")
    manifest = load_manifest(root, project)
    if _refuse_instance_only(http, manifest.privacy):
        raise PermissionError(
            f"project {project!r} is instance_only; HTTP MCP refuses it unless "
            f"{INSTANCE_ONLY_HTTP_ENV} is set"
        )
    context_path = root / "projects" / project / "context.md"
    if is_path_ignored(root, context_path):
        body = ""
    else:
        body = safe_read_bundle_file(root, project, "context.md") or ""
    data = manifest.to_dict()
    attach = visible_attach(root, list(manifest.attach))
    if http and not _http_serves_instance_only():
        attach = [a for a in attach if is_exportable(load_manifest(root, a))]
    data["attach"] = attach
    return {
        "slug": project,
        "manifest": data,
        "context": body,
        "knowledge": knowledge_index(root, project),
        "rendered": render_bundle_markdown(
            root,
            [project],
            include_attached=True,
            allow_instance_only=not http or _http_serves_instance_only(),
        ),
    }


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
    refuse_symlinks(root)
    if _core_stale(root):
        compile_instance(root)
    return (root / "CORE.md").read_text(encoding="utf-8")


def search_context(
    instance_root: Path,
    query: str,
    *,
    limit: int = SEARCH_CAP,
    project: str | None = None,
    allow_cross_project: bool = False,
    http: bool = False,
) -> list[dict[str, Any]]:
    """Case-insensitive search over titles, tags, and Observations. Capped."""
    root = Path(instance_root).expanduser().resolve()
    refuse_symlinks(root)
    needle = (query or "").strip().lower()
    if not needle:
        return []
    allowed = _allowed_slugs(
        root, project, allow_cross_project=allow_cross_project, http=http
    )
    cap = max(1, min(int(limit), SEARCH_CAP))
    hits: list[dict[str, Any]] = []
    for concept in load_instance(root).concepts:
        if not _concept_visible(root, concept, allowed):
            continue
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


def read_note(
    instance_root: Path,
    permalink: str,
    *,
    project: str | None = None,
    allow_cross_project: bool = False,
    http: bool = False,
) -> str:
    """Read a parsed concept by id, permalink, or exact concept-file path."""
    root = Path(instance_root).expanduser().resolve()
    refuse_symlinks(root)
    token = (permalink or "").strip()
    if not token:
        raise ValueError("permalink is required")
    if _blocked_note_path(token):
        raise PermissionError(f"refusing to read {token!r}")
    allowed = _allowed_slugs(
        root, project, allow_cross_project=allow_cross_project, http=http
    )

    concepts = load_concepts(root)
    for concept in concepts:
        path = concept.path.resolve()
        if not is_inside(path, root):
            continue
        if not _concept_visible(root, concept, allowed):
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
            if not _concept_visible(root, concept, allowed):
                raise PermissionError(f"refusing cross-project read of {token!r}")
            return concept.raw
    slug = project_slug_for(root, path)
    if slug and (allowed is None or slug not in allowed):
        raise PermissionError(f"refusing cross-project read of {token!r}")
    raise FileNotFoundError(f"no note with permalink {token!r}")


def propose_update(
    instance_root: Path,
    *,
    type: str,
    id: str,
    title: str,
    body: str,
    harness: str = "mcp",
    project: str | None = None,
) -> Path:
    """Write a schema-valid inbox proposal. Secrets/PII are redacted at write. Never applies."""
    root = Path(instance_root).expanduser().resolve()
    refuse_symlinks(root)
    if project and is_denied_slug(root, project):
        raise PermissionError(f"project {project!r} is denied")
    meta = {
        "action": "add",
        "harness": "manual" if harness == "mcp" else harness,
        "type": type,
        "id": id,
        "title": title,
    }
    if project:
        meta["project"] = project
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
