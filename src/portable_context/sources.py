"""Opt-in local chat-log sources (Claude Code, Cursor, Codex). Allowlist only."""

from __future__ import annotations

import hashlib
import json
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from portable_context.concept import load_context_yaml, split_frontmatter
from portable_context.inbox import propose
from portable_context.scan import load_extra_patterns, redact, scan_proposal_text
from portable_context.schema import validate_frontmatter

SOURCES_FILENAME = "sources.yaml"
SOURCES_LOCK_FILENAME = "sources.yaml.lock"
ALLOWED_TOOLS = ("claude-code", "cursor", "codex")

# Default session-store roots. Paths we have not verified on a given OS are marked
# uncertain in docs/design/daily-sync.md — detection still uses Path.home().
DEFAULT_STORE_REL = {
    "claude-code": Path(".claude") / "projects",
    "cursor": Path(".cursor") / "projects",
    "codex": Path(".codex") / "sessions",
}

SESSION_SUFFIXES = {".jsonl", ".json"}
INBOX_ITEM_TYPES = frozenset(
    {
        "fact",
        "preference",
        "behavior_rule",
        "project",
        "decision",
        "person",
        "org",
        "lesson",
    }
)


class SourcesError(ValueError):
    """Allowlist, symlink, or config error."""


@dataclass
class SourceEntry:
    id: str
    tool: str
    root: str
    project: str
    last_run: str | None = None
    seen: list[str] = field(default_factory=list)

    def root_path(self) -> Path:
        return Path(self.root).expanduser()


@dataclass
class Candidate:
    tool: str
    root: Path
    label: str
    session_count: int = 0


@dataclass
class SourcesRunResult:
    written: list[Path] = field(default_factory=list)
    dropped: list[tuple[str, str]] = field(default_factory=list)


def sources_path(instance_root: Path) -> Path:
    return Path(instance_root) / SOURCES_FILENAME


def sources_lock_path(instance_root: Path) -> Path:
    return Path(instance_root) / SOURCES_LOCK_FILENAME


@contextmanager
def sources_lock(instance_root: Path) -> Iterator[None]:
    """Exclusive lock around sources.yaml read-modify-write. No-op without fcntl."""
    lock_path = sources_lock_path(instance_root)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import fcntl
    except ImportError:
        yield
        return
    fh = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def auto_approve_enabled(instance_root: Path) -> bool:
    """Opt-in; off unless ``sync.auto_approve`` or sources.yaml says true."""
    from portable_context.config import load_instance_config

    if load_instance_config(instance_root).auto_approve is True:
        return True
    cfg = load_context_yaml(instance_root)
    sync = cfg.get("sync") if isinstance(cfg.get("sync"), dict) else {}
    if sync.get("auto_approve") is True:
        return True
    data = load_sources_doc(instance_root)
    return data.get("auto_approve") is True


def load_sources_doc(instance_root: Path) -> dict[str, Any]:
    path = sources_path(instance_root)
    if not path.is_file():
        return {"auto_approve": False, "entries": []}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise SourcesError(f"{path} must be a YAML mapping")
    data.setdefault("auto_approve", False)
    data.setdefault("entries", [])
    if not isinstance(data["entries"], list):
        raise SourcesError("sources.yaml entries must be a list")
    return data


def load_entries(instance_root: Path) -> list[SourceEntry]:
    doc = load_sources_doc(instance_root)
    out: list[SourceEntry] = []
    for raw in doc.get("entries") or []:
        if not isinstance(raw, dict):
            continue
        ident = str(raw.get("id") or "").strip()
        tool = str(raw.get("tool") or "").strip()
        root = str(raw.get("root") or "").strip()
        project = str(raw.get("project") or "").strip()
        if not ident or tool not in ALLOWED_TOOLS or not root or not project:
            continue
        seen = raw.get("seen") or []
        if not isinstance(seen, list):
            seen = []
        out.append(
            SourceEntry(
                id=ident,
                tool=tool,
                root=root,
                project=project,
                last_run=str(raw.get("last_run") or "") or None,
                seen=[str(x) for x in seen],
            )
        )
    return out


def source_still_listed(instance_root: Path, ident: str) -> bool:
    """Re-read sources.yaml. True only while ``ident`` is still on the allowlist."""
    return any(e.id == ident for e in load_entries(instance_root))


def merge_entry_progress(instance_root: Path, progress: dict[str, SourceEntry]) -> Path:
    """Persist last_run/seen only for ids still in the file. Never re-add a removed source."""
    with sources_lock(instance_root):
        current = load_entries(instance_root)
        merged: list[SourceEntry] = []
        for entry in current:
            if entry.id in progress:
                merged.append(progress[entry.id])
            else:
                merged.append(entry)
        return save_entries(instance_root, merged)


def save_entries(
    instance_root: Path,
    entries: list[SourceEntry],
    *,
    auto_approve: bool | None = None,
) -> Path:
    from portable_context.bundle import refuse_symlinks

    root = Path(instance_root).expanduser()
    refuse_symlinks(root, contents=False)
    root = root.resolve()
    path = sources_path(root)
    doc = load_sources_doc(root) if path.is_file() else {"auto_approve": False, "entries": []}
    if auto_approve is not None:
        doc["auto_approve"] = bool(auto_approve)
    doc["entries"] = [
        {
            "id": e.id,
            "tool": e.tool,
            "root": e.root,
            "project": e.project,
            **({"last_run": e.last_run} if e.last_run else {}),
            **({"seen": list(e.seen)} if e.seen else {}),
        }
        for e in entries
    ]
    path.write_text(
        yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return path


def allow_roots(instance_root: Path) -> list[Path]:
    return [e.root_path() for e in load_entries(instance_root)]


def _symlink_or_ancestor(path: Path) -> Path | None:
    """Return the path itself or an ancestor that is a symlink (unresolved)."""
    cur = Path(path).expanduser()
    for _ in range(64):
        if cur.is_symlink():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def assert_path_allowed(path: Path, allowed: Iterable[Path]) -> Path:
    """Refuse unticked paths and any symlink that would escape a ticked root.

    The path and every ancestor must not be a symlink. The resolved path must
    sit under one allowlisted root (also resolved without following a symlink
    at the root itself).
    """
    raw = Path(path).expanduser()
    leaked = _symlink_or_ancestor(raw)
    if leaked is not None:
        raise SourcesError(f"refusing symlink in source path: {leaked}")
    if not raw.exists():
        raise SourcesError(f"source path does not exist: {raw}")
    resolved = raw.resolve()
    roots = [Path(r).expanduser() for r in allowed]
    if not roots:
        raise SourcesError(f"refusing to read path outside allowlist: {raw}")
    for root in roots:
        leaked_root = _symlink_or_ancestor(root)
        if leaked_root is not None:
            raise SourcesError(f"refusing symlink in source root: {leaked_root}")
        if not root.exists():
            continue
        root_res = root.resolve()
        try:
            resolved.relative_to(root_res)
            return resolved
        except ValueError:
            continue
    raise SourcesError(f"refusing to read path outside allowlist: {raw}")


def read_source_text(path: Path, allowed: Iterable[Path]) -> str:
    """The only read path for session bytes. Tests spy on this via unticked canaries."""
    checked = assert_path_allowed(path, allowed)
    if checked.is_symlink() or not checked.is_file():
        raise SourcesError(f"refusing to read non-file source path: {path}")
    return checked.read_text(encoding="utf-8", errors="replace")


def iter_session_files(root: Path, allowed: Iterable[Path]) -> list[Path]:
    """Walk a ticked root without following symlinks. Refuse symlink entries."""
    root = assert_path_allowed(root, allowed)
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in list(dirnames):
            child = base / name
            if child.is_symlink():
                raise SourcesError(f"refusing symlink in source root: {child}")
        for name in filenames:
            child = base / name
            if child.is_symlink():
                raise SourcesError(f"refusing symlink in source root: {child}")
            if child.suffix.lower() in SESSION_SUFFIXES:
                files.append(child)
    return sorted(files)


def _home() -> Path:
    return Path.home()


def _claude_config_dir() -> Path:
    override = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return _home() / ".claude"


def _codex_home() -> Path:
    override = os.environ.get("CODEX_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    return _home() / ".codex"


def detect_candidates(*, home: Path | None = None) -> list[Candidate]:
    """Discover session folders. Never reads file bodies — names and counts only."""
    home = home or _home()
    found: list[Candidate] = []
    claude = (_claude_config_dir() if home == _home() else home / ".claude") / "projects"
    if claude.is_dir() and not claude.is_symlink():
        for child in sorted(claude.iterdir()):
            if child.is_dir() and not child.is_symlink():
                n = sum(1 for p in child.glob("*.jsonl") if p.is_file() and not p.is_symlink())
                found.append(Candidate("claude-code", child, child.name, n))
    cursor = home / ".cursor" / "projects"
    if cursor.is_dir() and not cursor.is_symlink():
        for child in sorted(cursor.iterdir()):
            if not child.is_dir() or child.is_symlink():
                continue
            transcripts = child / "agent-transcripts"
            if transcripts.is_dir() and not transcripts.is_symlink():
                n = sum(
                    1
                    for p in transcripts.rglob("*.jsonl")
                    if p.is_file() and not p.is_symlink()
                )
                found.append(Candidate("cursor", transcripts, child.name, n))
    sessions = (_codex_home() if home == _home() else home / ".codex") / "sessions"
    if sessions.is_dir() and not sessions.is_symlink():
        n = sum(1 for p in sessions.rglob("*.jsonl") if p.is_file() and not p.is_symlink())
        found.append(Candidate("codex", sessions, "codex-sessions", n))
    return found


def _entry_id(tool: str, root: Path, project: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{tool}-{project}-{root.name}".lower()).strip("-")
    return (slug or "source")[:64]


def add_source(
    instance_root: Path,
    *,
    tool: str,
    root: Path,
    project: str,
    ident: str | None = None,
) -> SourceEntry:
    from portable_context.bundle import is_denied_slug, refuse_symlinks, require_listable_project

    if tool not in ALLOWED_TOOLS:
        raise SourcesError(f"unsupported tool {tool!r}; expected one of {', '.join(ALLOWED_TOOLS)}")
    instance_root = Path(instance_root).expanduser()
    refuse_symlinks(instance_root)
    instance_root = instance_root.resolve()
    require_listable_project(instance_root, project)
    if is_denied_slug(instance_root, project):
        raise SourcesError(f"project {project!r} is denied")
    raw = Path(root).expanduser()
    leaked = _symlink_or_ancestor(raw)
    if leaked is not None:
        raise SourcesError(f"refusing symlink in source root: {leaked}")
    if not raw.exists() or not raw.is_dir():
        raise SourcesError(f"source root is not a directory: {raw}")
    resolved = raw.resolve()
    with sources_lock(instance_root):
        entries = load_entries(instance_root)
        ident = (ident or _entry_id(tool, resolved, project)).strip()
        for existing in entries:
            if existing.id == ident:
                raise SourcesError(f"source id {ident!r} already exists")
            if Path(existing.root).expanduser().resolve() == resolved and existing.project == project:
                return existing
        entry = SourceEntry(id=ident, tool=tool, root=str(resolved), project=project)
        entries.append(entry)
        save_entries(instance_root, entries)
        return entry


def remove_source(instance_root: Path, ident: str) -> SourceEntry:
    with sources_lock(instance_root):
        entries = load_entries(instance_root)
        keep: list[SourceEntry] = []
        removed: SourceEntry | None = None
        for entry in entries:
            if entry.id == ident:
                removed = entry
            else:
                keep.append(entry)
        if removed is None:
            raise SourcesError(f"no source with id {ident!r}")
        save_entries(instance_root, keep)
        return removed


def _coerce_text(obj: Any) -> str:
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj.strip()
    if isinstance(obj, list):
        parts = [_coerce_text(x) for x in obj]
        return "\n".join(p for p in parts if p)
    if isinstance(obj, dict):
        for key in ("text", "content", "message", "body", "parts"):
            if key in obj:
                got = _coerce_text(obj[key])
                if got:
                    return got
    return ""


def session_text(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    chunks: list[str] = []
    if raw.startswith("{") or raw.startswith("["):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            text = _coerce_text(data)
            if text:
                return text
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            chunks.append(line)
            continue
        text = _coerce_text(obj)
        if text:
            chunks.append(text)
    return "\n".join(chunks)


HINTS = (
    "decid",
    "prefer",
    "remember",
    "standing",
    "blocker",
    "next step",
    "we will",
    "agreed",
    "ship",
    "always",
    "never store",
)


def _item_id_hash(seen: str, body: str) -> str:
    blob = f"{seen}\n{body}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:10]


def _with_item_digest(base: str, *, seen: str, body: str) -> str:
    """Keep a 10-char digest after truncating ``base`` to at most 69 characters."""
    digest = _item_id_hash(seen, body)
    ident = re.sub(r"[^a-z0-9._-]+", "-", (base or "").lower()).strip(".-")[:69]
    ident = ident.rstrip("-.")
    if not ident:
        ident = "lesson.sources"
    return f"{ident}-{digest}"


def _coerce_summarizer_type(raw: Any) -> str:
    name = str(raw or "").strip()
    if name in INBOX_ITEM_TYPES:
        return name
    return "lesson"


def extractive_items(
    text: str, *, project: str, source_id: str, seen: str
) -> list[dict[str, Any]]:
    """Deterministic fallback: no LLM. Keyword lines, else first substantial lines."""
    lines = [ln.strip() for ln in text.splitlines() if len(ln.strip()) >= 16]
    hits = [ln for ln in lines if any(h in ln.lower() for h in HINTS)]
    if not hits:
        hits = lines[:12]
    if not hits:
        return []
    body = "\n".join(hits[:16])
    head = re.sub(r"[^a-z0-9]+", "-", hits[0].lower()).strip("-")[:40] or "session"
    digest = _item_id_hash(seen, body)
    ident = f"lesson.sources-{source_id[:12]}-{head}-{digest}"
    ident = re.sub(r"[^a-z0-9._-]+", "-", ident.lower()).strip(".-")[:80]
    if not re.match(r"^[a-z][a-z0-9._-]*$", ident):
        ident = f"lesson.sources-session-{digest}"
    return [
        {
            "type": "lesson",
            "id": ident,
            "title": hits[0][:80],
            "body": body,
            "project": project,
            "status": "pending",
            "privacy": "instance_only",
            "generated": True,
            "verified": False,
        }
    ]


def summarize_session(
    text: str,
    *,
    project: str,
    source_id: str,
    instance_root: Path,
    seen: str,
    provider: str | None = None,
) -> list[dict[str, Any]]:
    """BYOK when a key is present; otherwise extractive heuristics (offline tests)."""
    extra = load_extra_patterns(instance_root)
    text = redact(text or "", extra=extra)
    if not text.strip():
        return []
    items: list[dict[str, Any]] | None = None
    if provider:
        items = _try_llm_items(
            text,
            project=project,
            source_id=source_id,
            instance_root=instance_root,
            seen=seen,
            provider=provider,
        )
    if not items:
        items = extractive_items(text, project=project, source_id=source_id, seen=seen)
    for item in items:
        item["type"] = _coerce_summarizer_type(item.get("type"))
    return items


def _try_llm_items(
    text: str,
    *,
    project: str,
    source_id: str,
    instance_root: Path,
    seen: str,
    provider: str | None,
) -> list[dict[str, Any]] | None:
    from portable_context.providers import MissingKeyError, chat, resolve_provider

    try:
        cfg = resolve_provider(instance_root, provider)
    except (MissingKeyError, SystemExit):
        return None
    prompt = (
        "Extract 0-3 durable context items as a JSON array of objects with keys "
        "type, id, title, body. Types: fact, preference, decision, lesson. "
        "Never include secrets or PII. If nothing durable, return [].\n\n"
        f"project: {project}\n\n{text[:8000]}"
    )
    try:
        raw = chat(cfg, [{"role": "user", "content": prompt}], max_tokens=1024, json_mode=True)
    except SystemExit:
        return None
    from portable_context.distill import _as_items, extract_json

    try:
        data = extract_json(raw)
        items = _as_items(data)
    except (ValueError, TypeError):
        return None
    out: list[dict[str, Any]] = []
    for item in items:
        body = str(item.get("body") or "")
        ident = _with_item_digest(
            str(item.get("id") or f"lesson.sources-{source_id[:8]}"),
            seen=seen,
            body=body,
        )
        if not re.match(r"^[a-z][a-z0-9._-]*$", ident):
            continue
        out.append(
            {
                "type": _coerce_summarizer_type(item.get("type")),
                "id": ident,
                "title": str(item.get("title") or ident)[:80],
                "body": body,
                "project": project,
                "status": "pending",
                "privacy": "instance_only",
                "generated": True,
                "verified": False,
            }
        )
    return out


def _file_token(path: Path) -> str:
    try:
        st = path.stat()
        return f"{path.name}:{int(st.st_mtime)}:{st.st_size}"
    except OSError:
        return path.name


def run_sources(
    instance_root: Path,
    *,
    provider: str | None = None,
) -> SourcesRunResult:
    """Summarize new sessions from ticked sources into pending inbox proposals."""
    from portable_context.bundle import refuse_symlinks

    root = Path(instance_root).expanduser()
    refuse_symlinks(root)
    root = root.resolve()
    from portable_context.config import load_instance_config

    load_instance_config(root)
    entries = load_entries(root)
    result = SourcesRunResult()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    auto = auto_approve_enabled(root)
    extra = load_extra_patterns(root)
    progress: dict[str, SourceEntry] = {}
    for entry in entries:
        if not source_still_listed(root, entry.id):
            continue
        allowed = [entry.root_path()]
        try:
            files = iter_session_files(entry.root_path(), allowed)
        except SourcesError:
            raise
        new_seen = list(entry.seen)
        for path in files:
            if not source_still_listed(root, entry.id):
                break
            token = _file_token(path)
            if token in entry.seen:
                continue
            raw = read_source_text(path, allowed)
            if not source_still_listed(root, entry.id):
                break
            source_findings = scan_proposal_text(raw, origin=path, extra=extra)
            text = session_text(raw)
            items = summarize_session(
                text,
                project=entry.project,
                source_id=entry.id,
                instance_root=root,
                seen=token,
                provider=provider,
            )
            kept = 0
            for item in items:
                body = str(item.get("body") or "")
                meta = {k: v for k, v in item.items() if k != "body"}
                meta["type"] = _coerce_summarizer_type(meta.get("type"))
                meta["review"] = "pending"
                blob = yaml.safe_dump(meta, sort_keys=False) + "\n" + body
                findings = scan_proposal_text(blob, origin=path, extra=extra)
                if auto and not findings and not source_findings:
                    meta["review"] = "approved"
                else:
                    meta["review"] = "pending"
                errors = validate_frontmatter(
                    {**meta, "action": "add", "harness": "sources"}, inbox=True
                )
                label = str(meta.get("id") or meta.get("title") or path.name)
                if errors:
                    result.dropped.append((label, "; ".join(errors)))
                    continue
                dest = propose(
                    root,
                    meta={k: v for k, v in meta.items() if k not in {"action", "harness"}},
                    body=body,
                    harness="sources",
                    session_id=entry.id,
                    action="add",
                )
                result.written.append(dest)
                kept += 1
            if items and kept == 0:
                continue
            new_seen.append(token)
            entry.seen = new_seen[-400:]
            entry.last_run = now
            if source_still_listed(root, entry.id):
                progress[entry.id] = entry
    merge_entry_progress(root, progress)
    return result


def format_entry(entry: SourceEntry) -> str:
    return f"{entry.id}\t{entry.tool}\t{entry.project}\t{entry.root}"


def interactive_add(instance_root: Path, *, home: Path | None = None) -> list[SourceEntry]:
    """Prompt for detected stores. No-op when stdin is not a TTY and nothing is passed."""
    import click

    cands = detect_candidates(home=home)
    if not cands:
        click.echo("no candidate session stores found")
        return []
    click.echo("Detected local session stores (tick which to include):")
    for i, cand in enumerate(cands, 1):
        click.echo(f"  [{i}] {cand.tool:12} {cand.label:40} {cand.root}  ({cand.session_count} files)")
    raw = click.prompt("Comma-separated numbers (empty = none)", default="", show_default=False)
    picks = []
    for part in raw.replace(" ", "").split(","):
        if not part:
            continue
        try:
            idx = int(part)
        except ValueError:
            continue
        if 1 <= idx <= len(cands):
            picks.append(cands[idx - 1])
    added: list[SourceEntry] = []
    for cand in picks:
        project = click.prompt(f"Bundle slug for {cand.label}", type=str)
        entry = add_source(
            instance_root, tool=cand.tool, root=cand.root, project=project.strip()
        )
        added.append(entry)
        click.echo(f"added {entry.id}")
    return added
