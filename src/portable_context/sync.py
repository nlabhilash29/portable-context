"""Nightly apply of approved inbox proposals. Never moves content across projects."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from portable_context.concept import normalize_body, split_frontmatter
from portable_context.inbox import (
    PRESERVE_ON_UPDATE,
    BlockedProjectError,
    _archive_proposal,
    _concept_meta,
    _find_by_id,
    apply_proposal,
    list_inbox,
)
from portable_context.scan import load_extra_patterns, scan_proposal_text, scan_tree

REVIEW_APPROVED = "approved"


class SyncError(ValueError):
    """User-facing sync failure (scan, git, apply)."""


@dataclass
class SyncResult:
    skipped: str | None = None
    applied: list[Path] = field(default_factory=list)
    skipped_dupes: list[Path] = field(default_factory=list)
    skipped_blocked: list[tuple[Path, str]] = field(default_factory=list)
    failed: list[tuple[Path, str]] = field(default_factory=list)
    committed: bool = False
    message: str = ""
    staged: list[Path] = field(default_factory=list)


def is_instance_root(path: Path) -> bool:
    """True when ``context.yaml`` marks a private instance (not the public template)."""
    return (Path(path) / "context.yaml").is_file()


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def near_identical(
    a_title: str,
    a_body: str,
    b_title: str,
    b_body: str,
) -> bool:
    """True when normalized title plus body is exactly equal."""
    a = _norm_text(f"{a_title}\n{a_body}")
    b = _norm_text(f"{b_title}\n{b_body}")
    if not a or not b:
        return False
    return a == b


INBOX_ONLY_FIELDS = frozenset(
    {"review", "harness", "action", "session_id", "privacy_guess", "source_span"}
)
# apply_proposal always rewrites updated_at; that alone is not a content change.
_SNAPSHOT_SKIP = INBOX_ONLY_FIELDS | {"updated_at"}


def _existing_texts(root: Path) -> list[tuple[str, str]]:
    from portable_context.concept import iter_on_disk_concepts

    return [(concept.title or "", concept.body or "") for concept in iter_on_disk_concepts(root)]


def _concept_snapshot(meta: dict[str, Any], body: str) -> tuple[dict[str, Any], str]:
    cleaned = {k: v for k, v in meta.items() if k not in _SNAPSHOT_SKIP}
    if not cleaned.get("sources"):
        cleaned.pop("sources", None)
    return cleaned, normalize_body(body)


def _preview_merge(
    old_meta: dict[str, Any],
    old_body: str,
    proposal_meta: dict[str, Any],
    proposal_body: str,
    ident: str,
) -> tuple[dict[str, Any], str]:
    """Same overlay as ``apply_proposal`` without writing or bumping ``updated_at``."""
    concept_meta = _concept_meta(proposal_meta, update=True)
    merged = dict(old_meta)
    for key, value in concept_meta.items():
        if key in PRESERVE_ON_UPDATE and key not in proposal_meta:
            continue
        if key in {"id", "updated_at"}:
            continue
        merged[key] = value
    sources = list(old_meta.get("sources") or [])
    for src in concept_meta.get("sources") or []:
        if src not in sources:
            sources.append(src)
    if old_meta.get("sources") or concept_meta.get("sources"):
        merged["sources"] = sources
    merged["id"] = old_meta.get("id") or ident
    if str(merged.get("status") or "") in {"draft", "pending"}:
        merged["status"] = "active"
    return merged, proposal_body or old_body


def _is_consumed_duplicate(
    root: Path,
    meta: dict[str, Any],
    body: str,
    existing_texts: list[tuple[str, str]],
) -> bool:
    """True when applying would change nothing. Supersede is never a duplicate."""
    action = str(meta.get("action") or "add").strip() or "add"
    if action == "supersede":
        return False
    ident = str(meta.get("id") or "").strip()
    existing = _find_by_id(root, ident) if ident else None
    if existing is not None:
        old_meta, old_body = split_frontmatter(existing.read_text(encoding="utf-8"))
        merged_meta, merged_body = _preview_merge(old_meta, old_body, meta, body, ident)
        return _concept_snapshot(merged_meta, merged_body) == _concept_snapshot(
            old_meta, old_body
        )
    if action != "add":
        return False
    title = str(meta.get("title") or "")
    return any(near_identical(title, body, t, b) for t, b in existing_texts)


def _proposal_text(path: Path) -> tuple[dict[str, Any], str]:
    return split_frontmatter(path.read_text(encoding="utf-8"))


def list_approved(root: Path, *, project: str | None = None) -> list[Path]:
    items = list_inbox(root, project=project)
    approved: list[Path] = []
    for path in items:
        meta, _body = _proposal_text(path)
        if str(meta.get("review") or "").strip() == REVIEW_APPROVED:
            approved.append(path)
    return approved


def _git_available(root: Path) -> bool:
    return (root / ".git").exists() and shutil_which_git()


def shutil_which_git() -> bool:
    from shutil import which

    return which("git") is not None


def _git(root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
    )


def _env_git_identity() -> tuple[str, str] | None:
    if os.environ.get("GITHUB_ACTIONS", "").strip() == "true":
        return (
            "github-actions[bot]",
            "41898282+github-actions[bot]@users.noreply.github.com",
        )
    name = (os.environ.get("GIT_AUTHOR_NAME") or os.environ.get("PCTX_GIT_NAME") or "").strip()
    email = (os.environ.get("GIT_AUTHOR_EMAIL") or os.environ.get("PCTX_GIT_EMAIL") or "").strip()
    if name and email:
        return (name, email)
    return None


def _git_identity_args() -> list[str]:
    """Use an explicit identity in CI so commit does not depend on host config."""
    pair = _env_git_identity()
    if not pair:
        return []
    name, email = pair
    return ["-c", f"user.name={name}", "-c", f"user.email={email}"]


def git_identity_configured(root: Path) -> bool:
    """True when a commit can be authored (env, CI, or git user.name + user.email)."""
    if _env_git_identity():
        return True
    name = _git(root, ["config", "--get", "user.name"])
    email = _git(root, ["config", "--get", "user.email"])
    return bool((name.stdout or "").strip() and (email.stdout or "").strip())


def require_git_identity(root: Path) -> None:
    if not _git_available(root):
        return
    if git_identity_configured(root):
        return
    raise SyncError(
        "git user.name and user.email are unset; refuse to sync. "
        "Set them on the repo, or set GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL, "
        "before applying proposals."
    )


def _rel_for_git(root: Path, path: Path) -> str | None:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        try:
            return Path(os.path.relpath(path, root)).as_posix()
        except ValueError:
            return None


def _commit_paths(root: Path, message: str, paths: list[Path]) -> bool:
    """Stage only ``paths`` (writes, moves, archives). Never ``git add -A``."""
    if not _git_available(root):
        return False
    to_add: list[str] = []
    seen: set[str] = set()
    for path in paths:
        rel = _rel_for_git(root, path)
        if not rel or rel in seen:
            continue
        ignored = _git(root, ["check-ignore", "-q", "--", rel])
        if ignored.returncode == 0:
            continue
        if path.exists():
            to_add.append(rel)
            seen.add(rel)
            continue
        tracked = _git(root, ["ls-files", "--", rel])
        if (tracked.stdout or "").strip():
            to_add.append(rel)
            seen.add(rel)
    if not to_add:
        return False
    add = _git(root, ["add", "--", *to_add])
    if add.returncode != 0:
        raise SyncError(f"git add failed: {(add.stderr or add.stdout).strip()}")
    ident = _git_identity_args()
    commit = _git(root, [*ident, "commit", "-m", message, "--", *to_add])
    if commit.returncode != 0:
        err = (commit.stderr or commit.stdout or "git commit failed").strip()
        raise SyncError(f"git commit failed: {err}")
    return True


def run_sync(
    instance_root: Path,
    *,
    commit: bool = True,
    project: str | None = None,
) -> SyncResult:
    """Merge only ``review: approved`` inbox proposals. Leave pending items alone.

    Fail-closed: privacy scan findings refuse apply and refuse to commit.
    Missing ``context.yaml`` is a successful no-op (public template / framework).
    """
    from portable_context.bundle import refuse_symlinks

    root = Path(instance_root).expanduser()
    refuse_symlinks(root, contents=False)
    if not root.exists():
        return SyncResult(skipped=f"path does not exist: {root}")
    root = root.resolve()
    if not is_instance_root(root):
        return SyncResult(
            skipped="not a portable-context instance (no context.yaml)",
            message="skip: not a portable-context instance (no context.yaml)",
        )

    refuse_symlinks(root)
    from portable_context.config import ConfigError, load_instance_config, prune_inbox

    try:
        inst_cfg = load_instance_config(root)
    except ConfigError as exc:
        raise SyncError(str(exc)) from exc
    extra = load_extra_patterns(root)
    pre = scan_tree(root)
    if pre:
        listing = "\n".join(f.format() for f in pre)
        raise SyncError("privacy scan failed; refuse to sync:\n" + listing)

    approved = list_approved(root, project=project)
    result = SyncResult()
    if commit and (approved or inst_cfg.retention_days is not None):
        require_git_identity(root)

    existing_texts = _existing_texts(root)
    extra = load_extra_patterns(root)
    touched: list[Path] = []
    for path in approved:
        meta, body = _proposal_text(path)
        findings = scan_proposal_text(path.read_text(encoding="utf-8"), origin=path, extra=extra)
        if findings:
            listing = "\n".join(f.format() for f in findings)
            raise SyncError(
                "privacy scan failed; refuse to sync:\n" + listing
            )
        title = str(meta.get("title") or "")
        if _is_consumed_duplicate(root, meta, body, existing_texts):
            archived = _archive_proposal(root, path)
            result.skipped_dupes.append(archived)
            for item in (archived, path):
                if item not in touched:
                    touched.append(item)
            continue
        try:
            dest = apply_proposal(root, path, touched=touched)
        except BlockedProjectError as exc:
            result.skipped_blocked.append((path, str(exc)))
            continue
        except (ValueError, SyncError) as exc:
            result.failed.append((path, str(exc)))
            continue
        result.applied.append(dest)
        existing_texts.append((title, body))

    post = scan_tree(root)
    if post:
        listing = "\n".join(f.format() for f in post)
        raise SyncError("privacy scan failed; refuse to commit:\n" + listing)

    pruned = prune_inbox(root, retention_days=inst_cfg.retention_days)
    for path in pruned:
        if path not in touched:
            touched.append(path)

    n = len(result.applied)
    d = len(result.skipped_dupes)
    blocked = len(result.skipped_blocked)
    failed = len(result.failed)
    if n or d or pruned or blocked or failed:
        message = f"pctx sync: apply {n} approved inbox proposal(s)"
        if d:
            message += f" ({d} duplicate(s) archived)"
        if blocked:
            message += f" ({blocked} denied or hidden skipped)"
        if failed:
            message += f" ({failed} failed)"
        if pruned:
            message += f" (pruned {len(pruned)} archived inbox file(s))"
    else:
        message = "sync: no approved inbox proposals"
    result.message = message
    result.staged = list(touched)
    if commit and (n or d or pruned):
        result.committed = _commit_paths(root, message, touched)
    return result
