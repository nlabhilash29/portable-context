"""Inbox proposals: propose and apply. Apply does not call an LLM."""

from __future__ import annotations

import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from portable_context.concept import (
    _safe_id_segment,
    dump_frontmatter,
    iter_on_disk_concepts,
    parse_concept,
    split_frontmatter,
    destination_for,
)
from portable_context.rulesync_wrap import permalink_from_id
from portable_context.scan import load_extra_patterns, redact, redact_data, scan_proposal_text
from portable_context.schema import validate_frontmatter


class BlockedProjectError(ValueError):
    """Proposal targets a deny_projects or ``.pctxignore``-hidden slug. Leave it in inbox."""


CONCEPT_FIELDS = {
    "type",
    "id",
    "title",
    "permalink",
    "status",
    "confidence",
    "created_at",
    "updated_at",
    "valid_from",
    "valid_until",
    "stale_after",
    "supersedes",
    "superseded_by",
    "sources",
    "privacy",
    "generated",
    "verified",
    "core",
    "pin",
    "tags",
    "project",
}


def inbox_dir(instance_root: Path) -> Path:
    path = instance_root / "inbox"
    path.mkdir(parents=True, exist_ok=True)
    return path


def import_conversation(
    instance_root: Path,
    source: Path,
    *,
    project: str,
    type_name: str = "lesson",
    ident: str | None = None,
    title: str | None = None,
) -> Path:
    """Redact a pasted/exported conversation summary into ``inbox/`` only.

    Never writes concepts. Tag with ``project:``. Used when the harness has no
    remote ``propose_update`` (ChatGPT / Grok Projects file uploads).
    """
    instance_root = Path(instance_root).expanduser()
    source = Path(source).expanduser()
    from portable_context.bundle import is_denied_slug, refuse_symlinks

    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    source = source.resolve()
    if not source.is_file():
        raise ValueError(f"import source is not a file: {source}")

    slug = (project or "").strip()
    if not slug:
        raise ValueError("project is required")
    if is_denied_slug(instance_root, slug):
        raise ValueError(f"project {slug!r} is denied (privacy.deny_projects)")
    body = source.read_text(encoding="utf-8")
    heading = ""
    for line in body.splitlines():
        if line.startswith("# "):
            heading = line[2:].strip()
            break
    stem = _safe_id_segment(source.stem.lower()) or "summary"
    ident = ident or f"lesson.import-{stem}"
    title = title or heading or f"Imported {source.name}"
    meta: dict[str, Any] = {
        "type": type_name,
        "id": ident,
        "title": title,
        "project": slug,
        "status": "draft",
        "privacy": "instance_only",
        "generated": True,
        "verified": False,
    }
    errors = validate_frontmatter({**meta, "action": "add"}, inbox=True)
    if errors:
        raise ValueError("inbox schema validation failed:\n" + "\n".join(errors))
    return propose(instance_root, meta=meta, body=body, harness="manual", action="add")


def propose(
    instance_root: Path,
    *,
    meta: dict[str, Any],
    body: str,
    harness: str = "manual",
    session_id: str | None = None,
    action: str = "add",
) -> Path:
    from portable_context.bundle import refuse_symlinks

    instance_root = Path(instance_root).expanduser()
    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H%M")
    harness = harness or "manual"
    filename = f"{stamp}-{harness}.md"
    dest = inbox_dir(instance_root) / filename
    n = 1
    while dest.exists():
        n += 1
        dest = inbox_dir(instance_root) / f"{stamp}-{harness}-{n}.md"

    payload = {
        "action": action,
        "harness": harness,
        "session_id": session_id or "",
        **meta,
    }
    ident = str(payload.get("id") or "")
    existing = _find_by_id(instance_root, ident) if ident else None
    creating_new = existing is None and action != "update"
    if creating_new:
        if "status" not in payload:
            payload["status"] = "draft" if action != "add" else "active"
        if "generated" not in payload:
            payload["generated"] = True
        if "verified" not in payload:
            payload["verified"] = False
        if "created_at" not in payload:
            payload["created_at"] = now.date().isoformat()
        if "privacy" not in payload:
            payload["privacy"] = "instance_only"
    if "updated_at" not in payload:
        payload["updated_at"] = now.date().isoformat()
    if creating_new and not payload.get("permalink") and payload.get("id"):
        payload["permalink"] = permalink_from_id(str(payload["id"]))
    extra = load_extra_patterns(instance_root)
    payload = redact_data(payload, extra=extra)
    body = redact(body or "", extra=extra)
    dest.write_text(dump_frontmatter(payload, body), encoding="utf-8")
    return dest


def _find_by_id(instance_root: Path, ident: str) -> Path | None:
    """Locate id on disk, including ignored, denied, and invalid-slug bundles.

    Does not serve those files; inbox apply uses this for collisions and
    supersede targets.
    """
    for concept in iter_on_disk_concepts(instance_root):
        if concept.id == ident:
            return concept.path
    return None


HIDDEN_MOVE_MSG = (
    "refusing to apply: hidden concept cannot be moved; propose a new concept instead"
)
MOVE_BUNDLE_MSG = (
    "supersede cannot move content between bundles; propose a new concept instead"
)
RESTRICT_MSG = (
    "refusing to supersede: destination is less restricted than a superseded concept"
)


def _concept_owner(instance_root: Path, path: Path):
    """Same owner classifier as ``load_concepts`` visibility."""
    from portable_context.bundle import owner_of

    meta, _ = split_frontmatter(path.read_text(encoding="utf-8"))
    return owner_of(instance_root, path, meta)


def _require_single_supersede_owner(instance_root: Path, old_ids: list[str]):
    """Return the single owner of every found superseded concept, or None.

    Missing ids are skipped. HIDDEN owners are refused. Mixed owners are a
    move between bundles.
    """
    from portable_context.bundle import ConceptOwner, OwnerKind

    owners: set[ConceptOwner] = set()
    for old_id in old_ids:
        path = _find_by_id(instance_root, old_id)
        if path is None:
            continue
        owners.add(_concept_owner(instance_root, path))
    if any(owner.kind is OwnerKind.HIDDEN for owner in owners):
        raise ValueError(HIDDEN_MOVE_MSG)
    if len(owners) > 1:
        raise ValueError(MOVE_BUNDLE_MSG)
    if not owners:
        return None
    return next(iter(owners))


PRESERVE_ON_UPDATE = ("created_at", "generated", "verified", "privacy", "core")


def _concept_meta(meta: dict[str, Any], *, update: bool = False) -> dict[str, Any]:
    out = {k: v for k, v in meta.items() if k in CONCEPT_FIELDS and v is not None}
    out.pop("action", None)
    out.pop("harness", None)
    out.pop("session_id", None)
    out.pop("privacy_guess", None)
    out.pop("source_span", None)
    if not update and "status" not in out:
        out["status"] = "active"
    if not update and not out.get("permalink") and out.get("id"):
        out["permalink"] = permalink_from_id(str(out["id"]))
    return out


def apply_proposal(
    instance_root: Path,
    proposal_path: Path,
    *,
    project: str | None = None,
    touched: list[Path] | None = None,
) -> Path:
    from portable_context.bundle import refuse_symlinks

    instance_root = Path(instance_root).expanduser()
    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    raw = proposal_path.read_text(encoding="utf-8")
    meta, body = split_frontmatter(raw)
    errors = validate_frontmatter(meta, inbox=True)
    if errors:
        raise ValueError("inbox schema validation failed:\n" + "\n".join(errors))
    tagged = str(meta.get("project") or "").strip()
    if project:
        if tagged and tagged != project:
            raise ValueError(
                f"proposal project {tagged!r} does not match --project {project!r}"
            )
        if not tagged:
            meta["project"] = project
            tagged = project
    if str(meta.get("type") or "") == "project":
        from portable_context.bundle import SLUG_PATTERN

        if not tagged:
            raise ValueError(
                "type: project requires a valid project: slug "
                f"matching {SLUG_PATTERN}; never derived from id"
            )

    findings = scan_proposal_text(
        raw, origin=proposal_path, extra=load_extra_patterns(instance_root)
    )
    if findings:
        raise ValueError(
            "privacy scan failed; refuse to apply:\n"
            + "\n".join(f.format() for f in findings)
        )

    action = str(meta.get("action") or "add")
    ident = str(meta.get("id") or "")
    existing = _find_by_id(instance_root, ident) if ident else None
    updating = action == "update" or (action == "add" and existing is not None)
    if tagged:
        from portable_context.bundle import (
            bundle_is_ignored,
            is_denied_slug,
            require_listable_project,
        )

        if is_denied_slug(instance_root, tagged):
            raise BlockedProjectError(
                f"refusing to apply: project {tagged!r} is denied (privacy.deny_projects)"
            )
        if bundle_is_ignored(instance_root, tagged):
            raise BlockedProjectError(
                f"refusing to apply: project {tagged!r} is hidden (.pctxignore)"
            )
        require_listable_project(instance_root, tagged)
    if updating and existing is not None:
        from portable_context.bundle import OwnerKind

        existing_owner = _concept_owner(instance_root, existing)
        if existing_owner.kind is OwnerKind.HIDDEN:
            dest_would_move = bool(tagged)
            if dest_would_move:
                raise ValueError(HIDDEN_MOVE_MSG)
        elif tagged:
            if existing_owner.kind is OwnerKind.SHARED:
                raise ValueError(
                    f"refusing to change bundle for {ident!r}; propose a new concept instead"
                )
            if (
                existing_owner.kind is OwnerKind.BUNDLE
                and tagged != existing_owner.slug
            ):
                raise ValueError(
                    f"refusing to change bundle for {ident!r} from {existing_owner.slug!r} "
                    f"to {tagged!r}; propose a new concept instead"
                )
    if action == "supersede":
        from portable_context.bundle import OwnerKind

        old_ids = [str(x) for x in (meta.get("supersedes") or [])]
        owner = _require_single_supersede_owner(instance_root, old_ids)
        if owner is not None:
            if tagged:
                if owner.kind is not OwnerKind.BUNDLE or tagged != owner.slug:
                    raise ValueError(MOVE_BUNDLE_MSG)
            elif owner.kind is OwnerKind.BUNDLE and owner.slug:
                meta["project"] = owner.slug
    concept_meta = _concept_meta(meta, update=updating)
    today = datetime.now(timezone.utc).date().isoformat()
    concept_meta["updated_at"] = today
    if str(concept_meta.get("status") or meta.get("status") or "") in {"draft", "pending"}:
        concept_meta["status"] = "active"

    if updating:
        if not existing:
            raise ValueError(f"cannot update: id {ident!r} not found")
        old_meta, old_body = split_frontmatter(existing.read_text(encoding="utf-8"))
        merged = dict(old_meta)
        for key, value in concept_meta.items():
            if key in PRESERVE_ON_UPDATE and key not in meta:
                continue
            if key == "id":
                continue
            merged[key] = value
        sources = list(old_meta.get("sources") or [])
        for src in concept_meta.get("sources") or []:
            if src not in sources:
                sources.append(src)
        merged["sources"] = sources
        merged["id"] = old_meta.get("id") or ident
        merged["updated_at"] = today
        if str(merged.get("status") or "") in {"draft", "pending"}:
            merged["status"] = "active"
        existing.write_text(dump_frontmatter(merged, body or old_body), encoding="utf-8")
        archived = _archive_proposal(instance_root, proposal_path)
        _note_touched(touched, existing, archived, proposal_path)
        return existing

    if action == "supersede":
        old_ids = [str(x) for x in (meta.get("supersedes") or [])]
        if ident and ident in old_ids:
            raise ValueError(
                f"refusing to supersede: new id {ident!r} equals a superseded id"
            )
        if existing is not None:
            raise ValueError(
                f"refusing to supersede: new id {ident!r} already exists at {existing}"
            )
        dest = destination_for(concept_meta, instance_root)
        if dest.exists():
            occupying = parse_concept(dest)
            occ_id = occupying.id if occupying is not None else None
            if occ_id is None or occ_id not in old_ids:
                label = occ_id if occ_id is not None else "a different file"
                raise ValueError(
                    f"refusing to supersede: {dest} is occupied by {label}"
                )
        from portable_context.bundle import restriction_of

        dest_restriction = restriction_of(instance_root, dest, concept_meta)
        if dest_restriction.blocked:
            raise BlockedProjectError(
                f"refusing to apply: destination {dest} is denied or hidden"
            )
        for old_id in old_ids:
            old_path = _find_by_id(instance_root, old_id)
            if old_path is None:
                continue
            old_meta, _ = split_frontmatter(old_path.read_text(encoding="utf-8"))
            src_restriction = restriction_of(instance_root, old_path, old_meta)
            if src_restriction.blocked or not dest_restriction.at_least_as_restricted_as(
                src_restriction
            ):
                raise ValueError(RESTRICT_MSG)
        dest.parent.mkdir(parents=True, exist_ok=True)
        archive = instance_root / "archive"
        archive.mkdir(parents=True, exist_ok=True)
        for old_id in old_ids:
            old_path = _find_by_id(instance_root, old_id)
            if not old_path:
                continue
            old_meta, old_body = split_frontmatter(old_path.read_text(encoding="utf-8"))
            old_meta["status"] = "superseded"
            old_meta["superseded_by"] = ident or None
            archived = archive / old_path.name
            n = 1
            while archived.exists():
                n += 1
                archived = archive / f"{old_path.stem}-{n}{old_path.suffix}"
            archived.write_text(dump_frontmatter(old_meta, old_body), encoding="utf-8")
            old_path.unlink()
            _note_touched(touched, archived, old_path)
        dest.write_text(dump_frontmatter(concept_meta, body), encoding="utf-8")
        archived_proposal = _archive_proposal(instance_root, proposal_path)
        _note_touched(touched, dest, archived_proposal, proposal_path)
        return dest

    dest = destination_for(concept_meta, instance_root)
    from portable_context.bundle import restriction_of

    if restriction_of(instance_root, dest, concept_meta).blocked:
        raise BlockedProjectError(
            f"refusing to apply: destination {dest} is denied or hidden"
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and not existing:
        occupying = parse_concept(dest)
        occ_id = occupying.id if occupying is not None else None
        if occ_id is None or occ_id != ident:
            label = occ_id if occ_id is not None else "a different file"
            raise ValueError(f"refusing to write: {dest} is occupied by {label}")
    dest.write_text(dump_frontmatter(concept_meta, body), encoding="utf-8")
    archived_proposal = _archive_proposal(instance_root, proposal_path)
    _note_touched(touched, dest, archived_proposal, proposal_path)
    return dest


def _note_touched(touched: list[Path] | None, *paths: Path) -> None:
    if touched is None:
        return
    for path in paths:
        if path not in touched:
            touched.append(path)


def _archive_proposal(instance_root: Path, proposal_path: Path) -> Path:
    applied = instance_root / "inbox" / "applied"
    applied.mkdir(parents=True, exist_ok=True)
    target = applied / proposal_path.name
    n = 1
    while target.exists():
        n += 1
        target = applied / f"{proposal_path.stem}-{n}{proposal_path.suffix}"
    shutil.move(str(proposal_path), str(target))
    return target


_INBOX_STEM = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{4})-(.*)$")


def _inbox_sort_key(path: Path) -> tuple[str, str, int]:
    stem = path.stem
    match = _INBOX_STEM.match(stem)
    if not match:
        return (stem, "", 0)
    stamp, rest = match.group(1), match.group(2)
    suffix = re.match(r"^(.*)-(\d+)$", rest)
    if suffix:
        return (stamp, suffix.group(1), int(suffix.group(2)))
    return (stamp, rest, 0)


def list_inbox(
    instance_root: Path, *, project: str | None = None, review: str | None = None
) -> list[Path]:
    from portable_context.bundle import refuse_symlinks

    instance_root = Path(instance_root).expanduser()
    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    folder = instance_root / "inbox"
    if not folder.is_dir():
        return []
    items = [
        p
        for p in folder.glob("*.md")
        if p.is_file() and p.parent.name != "applied"
    ]
    if project or review:
        filtered: list[Path] = []
        for path in items:
            meta, _body = split_frontmatter(path.read_text(encoding="utf-8"))
            if project and str(meta.get("project") or "").strip() != project:
                continue
            if review and str(meta.get("review") or "").strip() != review:
                continue
            filtered.append(path)
        items = filtered
    return sorted(items, key=_inbox_sort_key)


def _proposal_matches(path: Path, ident: str) -> bool:
    ident = ident.strip()
    if not ident:
        return False
    if path.name == ident or path.stem == ident:
        return True
    ident_norm = ident.replace("\\", "/")
    path_norm = str(path).replace("\\", "/")
    if ident_norm == path_norm or ident_norm.endswith("/" + path.name):
        return True
    candidate = Path(ident).expanduser()
    try:
        if candidate.is_file() and candidate.resolve() == path.resolve():
            return True
    except OSError:
        pass
    meta, _body = split_frontmatter(path.read_text(encoding="utf-8"))
    return str(meta.get("id") or "") == ident


def set_review(instance_root: Path, ident: str, review: str) -> list[Path]:
    """Mark one inbox proposal approved / rejected / pending. Does not apply.

    ``ident`` may be a concept id, proposal filename, or path. Matching more
    than one file is an error.
    """
    if review not in {"pending", "approved", "rejected"}:
        raise ValueError("review must be pending, approved, or rejected")
    matches = [path for path in list_inbox(instance_root) if _proposal_matches(path, ident)]
    if not matches:
        raise ValueError(f"no inbox proposal matching {ident!r}")
    if len(matches) > 1:
        listing = ", ".join(p.name for p in matches)
        raise ValueError(f"{ident!r} matches more than one inbox proposal: {listing}")
    path = matches[0]
    meta, body = split_frontmatter(path.read_text(encoding="utf-8"))
    meta["review"] = review
    path.write_text(dump_frontmatter(meta, body), encoding="utf-8")
    return [path]
