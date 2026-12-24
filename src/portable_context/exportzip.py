"""One-time bulk import of Claude.ai / ChatGPT data-export zips. Never scheduled."""

from __future__ import annotations

import json
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from portable_context.bundle import (
    BundleError,
    ImportPlan,
    apply_import_plan,
    bundle_dir,
    load_manifest,
    refuse_symlinks,
    slugify_folder,
)
from portable_context.scan import Finding, scan_one_file

KIND_CHATGPT = "chatgpt-export"
KIND_CLAUDE = "claude-export"
SPLIT_ZIP_NAME = re.compile(r"^conversations-\d+\.zip$", re.I)
SPLIT_EXPORT_MSG = (
    "this looks like a Claude split data export (conversations-*.zip sidecar "
    "files, or a manifest with no conversations.json). Nested-zip parsing is "
    "not supported yet. Flatten the export so conversations.json sits at the "
    "top level of a single zip, then retry."
)

# Uncompressed caps. ``--max-size`` overrides the total; per-member is min(512 MiB, total).
DEFAULT_MAX_TOTAL = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_MEMBER = 512 * 1024 * 1024
_EXTRACT_CHUNK = 1024 * 1024
_S_IFMT = 0o170000
_S_IFLNK = 0o120000
# Declared-size / CRC lies surface as these, not as a clean ExportError.
_EXTRACT_CORRUPT = (zipfile.BadZipFile, zlib.error, EOFError, OSError)


class ExportError(BundleError):
    """Malformed or unreadable data-export zip."""


@dataclass
class ExportGroup:
    """One conversation or Claude project → one instance_only bundle."""

    kind: str
    source_id: str
    title: str
    slug: str
    body: str
    findings: list[Finding] = field(default_factory=list)
    skipped: str | None = None


@dataclass
class ExportPlan:
    kind: str
    groups: list[ExportGroup] = field(default_factory=list)
    written: list[Path] = field(default_factory=list)
    skipped_existing: list[str] = field(default_factory=list)
    skipped_findings: list[str] = field(default_factory=list)


def _zip_unix_mode(info: zipfile.ZipInfo) -> int:
    return (info.external_attr >> 16) & 0xFFFF


def is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """True when ZipInfo.external_attr encodes a Unix symlink (S_IFLNK)."""
    mode = _zip_unix_mode(info)
    return stat.S_ISLNK(mode) or (mode & _S_IFMT) == _S_IFLNK


def _is_zip_dir(info: zipfile.ZipInfo) -> bool:
    name = info.filename.replace("\\", "/")
    return info.is_dir() or name.endswith("/")


def _resolved_max_sizes(
    max_size: int | None,
    max_member_size: int | None,
) -> tuple[int, int]:
    total = DEFAULT_MAX_TOTAL if max_size is None else int(max_size)
    member = DEFAULT_MAX_MEMBER if max_member_size is None else int(max_member_size)
    if total < 0 or member < 0:
        raise ExportError("uncompressed size cap must be non-negative")
    return total, min(member, total)


def _check_declared_sizes(
    members: list[zipfile.ZipInfo],
    *,
    max_total: int,
    max_member: int,
) -> None:
    total = 0
    for info in members:
        if _is_zip_dir(info):
            continue
        size = int(info.file_size)
        if size < 0:
            raise ExportError(f"zip member {info.filename!r} has negative uncompressed size")
        if size > max_member:
            raise ExportError(
                f"zip member {info.filename!r} uncompressed size {size} exceeds "
                f"per-member cap of {max_member} bytes"
            )
        total += size
        if total > max_total:
            raise ExportError(
                f"zip uncompressed size {total} exceeds cap of {max_total} bytes"
            )


def _safe_zip_members(zf: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    out: list[zipfile.ZipInfo] = []
    for info in zf.infolist():
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or name.startswith("\\"):
            raise ExportError(f"refusing zip entry with absolute path: {info.filename!r}")
        parts = Path(name).parts
        if ".." in parts:
            raise ExportError(f"refusing zip entry with parent segment: {info.filename!r}")
        if is_zip_symlink(info):
            raise ExportError(
                f"refusing zip entry that is a symbolic link: {info.filename!r}"
            )
        out.append(info)
    return out


def _member_target(dest: Path, info: zipfile.ZipInfo) -> Path:
    name = info.filename.replace("\\", "/").lstrip("/")
    target = dest.joinpath(*Path(name).parts) if name else dest
    dest_res = dest.resolve()
    try:
        target.resolve().relative_to(dest_res)
    except ValueError as exc:
        raise ExportError(f"refusing zip entry outside destination: {info.filename!r}") from exc
    return target


def extract_zip(
    zip_path: Path,
    dest: Path,
    *,
    max_size: int | None = None,
    max_member_size: int | None = None,
) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    empty_start = not any(dest.iterdir())
    max_total, max_member = _resolved_max_sizes(max_size, max_member_size)
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = _safe_zip_members(zf)
            _check_declared_sizes(members, max_total=max_total, max_member=max_member)
            total = 0
            for info in members:
                target = _member_target(dest, info)
                if _is_zip_dir(info):
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                member_got = 0
                with zf.open(info, "r") as src, target.open("wb") as out:
                    while True:
                        try:
                            chunk = src.read(_EXTRACT_CHUNK)
                        except _EXTRACT_CORRUPT as exc:
                            raise ExportError(
                                f"zip is corrupt or truncated while extracting "
                                f"{info.filename!r}: {exc}"
                            ) from exc
                        if not chunk:
                            break
                        member_got += len(chunk)
                        total += len(chunk)
                        if member_got > max_member or total > max_total:
                            raise ExportError(
                                f"zip uncompressed size exceeds cap "
                                f"({max_total} bytes total, {max_member} per member) "
                                f"while extracting {info.filename!r}"
                            )
                        out.write(chunk)
    except ExportError:
        if empty_start:
            shutil.rmtree(dest, ignore_errors=True)
        raise
    except _EXTRACT_CORRUPT as exc:
        if empty_start:
            shutil.rmtree(dest, ignore_errors=True)
        raise ExportError(
            f"zip is corrupt or truncated while extracting {zip_path.name}: {exc}"
        ) from exc
    except Exception:
        if empty_start:
            shutil.rmtree(dest, ignore_errors=True)
        raise
    # Some exports nest a single top-level folder.
    children = [p for p in dest.iterdir() if not p.name.startswith(".")]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return dest


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_named(root: Path, name: str) -> Path | None:
    direct = root / name
    if direct.is_file() and not direct.is_symlink():
        return direct
    matches = [p for p in root.rglob(name) if p.is_file() and not p.is_symlink()]
    return matches[0] if matches else None


def looks_like_split_export(extracted: Path) -> bool:
    """True for newer Claude layouts: nested conversations-000.zip or a manifest without conversations.json."""
    for path in extracted.rglob("*"):
        if path.is_file() and not path.is_symlink() and SPLIT_ZIP_NAME.match(path.name):
            return True
    if _find_named(extracted, "conversations.json") is not None:
        return False
    for name in ("manifest.json", "manifest.txt", "export_manifest.json", "index.json"):
        if _find_named(extracted, name) is not None:
            return True
    return False


def detect_kind(extracted: Path) -> str:
    conv = _find_named(extracted, "conversations.json")
    projects = _find_named(extracted, "projects.json")
    if conv is None:
        if looks_like_split_export(extracted):
            raise ExportError(SPLIT_EXPORT_MSG)
        raise ExportError("not a Claude.ai or ChatGPT data export (no conversations.json)")
    try:
        data = _read_json(conv)
    except (json.JSONDecodeError, OSError) as exc:
        raise ExportError(f"conversations.json is not valid JSON: {exc}") from exc
    sample: Any = None
    if isinstance(data, list) and data:
        sample = data[0]
    elif isinstance(data, dict):
        for key in ("conversations", "items", "data"):
            if isinstance(data.get(key), list) and data[key]:
                sample = data[key][0]
                break
        if sample is None:
            sample = data
    if isinstance(sample, dict) and "mapping" in sample and (
        "current_node" in sample or "id" in sample or "conversation_id" in sample
    ):
        return KIND_CHATGPT
    if projects is not None or (
        isinstance(sample, dict)
        and ("chat_messages" in sample or "chat_messages" in sample or "uuid" in sample)
    ):
        return KIND_CLAUDE
    # Fall back: mapping tree is ChatGPT; otherwise Claude-shaped.
    if isinstance(sample, dict) and "mapping" in sample:
        return KIND_CHATGPT
    return KIND_CLAUDE


def chatgpt_transcript(conv: dict[str, Any]) -> str:
    mapping = conv.get("mapping") or {}
    if not isinstance(mapping, dict):
        return ""
    node = conv.get("current_node")
    parts: list[str] = []
    seen: set[str] = set()
    while node and node not in seen:
        seen.add(str(node))
        item = mapping.get(node) or {}
        if not isinstance(item, dict):
            break
        msg = item.get("message") or {}
        if isinstance(msg, dict):
            content = msg.get("content") or {}
            blob = ""
            if isinstance(content, dict):
                for part in content.get("parts") or []:
                    if isinstance(part, str) and part.strip():
                        blob += part.strip() + "\n"
            elif isinstance(content, str):
                blob = content
            if blob.strip():
                role = str((msg.get("author") or {}).get("role") or msg.get("role") or "")
                prefix = f"{role}: " if role else ""
                parts.append(prefix + blob.strip())
        node = item.get("parent")
    return "\n\n".join(reversed(parts))


def claude_transcript(conv: dict[str, Any]) -> str:
    msgs = conv.get("chat_messages") or conv.get("messages") or []
    if not isinstance(msgs, list):
        return ""
    parts: list[str] = []
    for msg in msgs:
        if not isinstance(msg, dict):
            continue
        sender = str(msg.get("sender") or msg.get("role") or "")
        text = msg.get("text") or msg.get("content") or ""
        if isinstance(text, list):
            chunks = []
            for block in text:
                if isinstance(block, str):
                    chunks.append(block)
                elif isinstance(block, dict):
                    chunks.append(str(block.get("text") or block.get("content") or ""))
            text = "\n".join(c for c in chunks if c)
        text = str(text).strip()
        if text:
            prefix = f"{sender}: " if sender else ""
            parts.append(prefix + text)
    return "\n\n".join(parts)


def _conversations(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("conversations", "items", "data"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _unique_slug(title: str, used: set[str], *, fallback: str) -> str:
    base = slugify_folder(title) or slugify_folder(fallback) or "import"
    slug = base
    n = 2
    while slug in used:
        slug = f"{base}-{n}"[:64].strip("-_")
        n += 1
    used.add(slug)
    return slug


def plan_chatgpt(extracted: Path) -> list[ExportGroup]:
    conv_path = _find_named(extracted, "conversations.json")
    if conv_path is None:
        raise ExportError("ChatGPT export missing conversations.json")
    groups: list[ExportGroup] = []
    used: set[str] = set()
    for conv in _conversations(_read_json(conv_path)):
        cid = str(conv.get("id") or conv.get("conversation_id") or conv.get("uuid") or "")
        title = str(conv.get("title") or "conversation")
        body = chatgpt_transcript(conv)
        slug = _unique_slug(title, used, fallback=cid or "conversation")
        groups.append(
            ExportGroup(
                kind=KIND_CHATGPT,
                source_id=cid or slug,
                title=title,
                slug=slug,
                body=body or f"# {title}\n",
            )
        )
    return groups


def plan_claude(extracted: Path) -> list[ExportGroup]:
    conv_path = _find_named(extracted, "conversations.json")
    if conv_path is None:
        raise ExportError("Claude export missing conversations.json")
    project_titles: dict[str, str] = {}
    projects_path = _find_named(extracted, "projects.json")
    if projects_path is not None:
        raw = _read_json(projects_path)
        rows = raw if isinstance(raw, list) else raw.get("projects") if isinstance(raw, dict) else []
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                pid = str(row.get("uuid") or row.get("id") or "")
                name = str(row.get("name") or row.get("title") or pid)
                if pid:
                    project_titles[pid] = name
    grouped: dict[str, list[dict[str, Any]]] = {}
    unused: list[dict[str, Any]] = []
    for conv in _conversations(_read_json(conv_path)):
        pid = str(conv.get("project_uuid") or conv.get("project_id") or "")
        if pid:
            grouped.setdefault(pid, []).append(conv)
        else:
            unused.append(conv)
    groups: list[ExportGroup] = []
    used: set[str] = set()
    for pid, convs in grouped.items():
        title = project_titles.get(pid) or pid
        bodies = []
        for conv in convs:
            heading = str(conv.get("name") or conv.get("title") or "conversation")
            bodies.append(f"## {heading}\n\n{claude_transcript(conv)}")
        slug = _unique_slug(title, used, fallback=pid)
        groups.append(
            ExportGroup(
                kind=KIND_CLAUDE,
                source_id=pid,
                title=title,
                slug=slug,
                body="\n\n".join(bodies) or f"# {title}\n",
            )
        )
    for conv in unused:
        cid = str(conv.get("uuid") or conv.get("id") or "")
        title = str(conv.get("name") or conv.get("title") or "conversation")
        slug = _unique_slug(title, used, fallback=cid or "conversation")
        groups.append(
            ExportGroup(
                kind=KIND_CLAUDE,
                source_id=cid or slug,
                title=title,
                slug=slug,
                body=claude_transcript(conv) or f"# {title}\n",
            )
        )
    return groups


def format_export_plan(plan: ExportPlan) -> str:
    lines = [f"kind: {plan.kind}"]
    for group in plan.groups:
        dest = f"projects/{group.slug} (privacy: instance_only)"
        if group.skipped:
            lines.append(f"  skip {group.title!r} -> {dest}: {group.skipped}")
            continue
        lines.append(f"  {group.title!r} -> {dest}  source_id={group.source_id}")
        if group.findings:
            for finding in group.findings:
                lines.append(f"    SCAN {finding.format()}")
    if plan.skipped_existing:
        lines.append("already present (idempotent skip): " + ", ".join(plan.skipped_existing))
    if plan.skipped_findings:
        lines.append("skipped (scan findings): " + ", ".join(plan.skipped_findings))
    return "\n".join(lines) + "\n"


def _existing_source_ids(instance_root: Path) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    projects = instance_root / "projects"
    if not projects.is_dir():
        return found
    for child in projects.iterdir():
        if not child.is_dir() or child.name.startswith("."):
            continue
        try:
            manifest = load_manifest(instance_root, child.name)
        except (BundleError, OSError, ValueError):
            continue
        kind = str((manifest.source or {}).get("kind") or "")
        sid = str((manifest.source or {}).get("id") or "")
        if kind and sid:
            found.add((kind, sid))
    return found


def _stage_group(group: ExportGroup, staging_root: Path) -> Path:
    folder = staging_root / group.slug
    folder.mkdir(parents=True)
    (folder / "context.md").write_text(
        f"# {group.title}\n\nImported from a {group.kind} data export. Synthetic or user-owned.\n",
        encoding="utf-8",
    )
    knowledge = folder / "knowledge"
    knowledge.mkdir()
    safe = re.sub(r"[^a-z0-9._-]+", "-", group.source_id.lower()).strip("-") or "export"
    (knowledge / f"{safe}.md").write_text(
        f"# {group.title}\n\n{group.body}\n",
        encoding="utf-8",
    )
    return folder


def import_export_zip(
    instance_root: Path,
    zip_path: Path,
    *,
    dry_run: bool = False,
    force: bool = False,
    max_size: int | None = None,
    max_member_size: int | None = None,
) -> ExportPlan:
    """Auto-detect ChatGPT or Claude export. Each group → instance_only bundle."""
    instance_root = Path(instance_root).expanduser()
    zip_path = Path(zip_path).expanduser()
    refuse_symlinks(instance_root)
    refuse_symlinks(zip_path, contents=False)
    from portable_context.config import ConfigError, load_instance_config

    try:
        inst_cfg = load_instance_config(instance_root)
    except ConfigError as exc:
        raise ExportError(str(exc)) from exc
    if max_size is None:
        max_size = inst_cfg.import_max_total
    if max_member_size is None:
        max_member_size = inst_cfg.import_max_member
    instance_root = instance_root.resolve()
    zip_path = zip_path.resolve()
    if zip_path.is_symlink() or not zip_path.is_file():
        raise ExportError(f"export is not a regular file: {zip_path}")
    if not zipfile.is_zipfile(zip_path):
        raise ExportError(f"not a zip file: {zip_path}")

    tmp = Path(tempfile.mkdtemp(prefix="pctx-export-"))
    staging_root = Path(tempfile.mkdtemp(prefix="pctx-export-stage-"))
    try:
        extracted = extract_zip(
            zip_path, tmp, max_size=max_size, max_member_size=max_member_size
        )
        kind = detect_kind(extracted)
        groups = plan_chatgpt(extracted) if kind == KIND_CHATGPT else plan_claude(extracted)
        plan = ExportPlan(kind=kind, groups=groups)
        existing_ids = _existing_source_ids(instance_root)
        for group in groups:
            if (group.kind, group.source_id) in existing_ids and not force:
                group.skipped = "already imported (same source id)"
                plan.skipped_existing.append(group.slug)
                continue
            dest = bundle_dir(instance_root, group.slug)
            if dest.exists() and any(dest.iterdir()) and not force:
                group.skipped = "bundle exists"
                plan.skipped_existing.append(group.slug)
                continue
            folder = _stage_group(group, staging_root)
            extra_findings: list[Finding] = []
            for path in folder.rglob("*"):
                if path.is_file() and not path.is_symlink():
                    extra_findings.extend(scan_one_file(path, instance_root))
            group.findings = extra_findings
            if extra_findings:
                group.skipped = "privacy scan findings"
                plan.skipped_findings.append(group.slug)
                continue
            if dry_run:
                continue
            import_plan = ImportPlan(
                slug=group.slug,
                source=folder,
                context_file=folder / "context.md",
                knowledge_files=[p for p in (folder / "knowledge").iterdir() if p.is_file()],
            )
            written = apply_import_plan(instance_root, import_plan, force=force)
            # Stamp export source id so a re-run is idempotent.
            manifest = load_manifest(instance_root, group.slug)
            manifest.source = {"kind": group.kind, "id": group.source_id, "title": group.title}
            import yaml

            (written / "manifest.yaml").write_text(
                yaml.safe_dump(manifest.to_dict(), sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
            plan.written.append(written)
        return plan
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(staging_root, ignore_errors=True)
