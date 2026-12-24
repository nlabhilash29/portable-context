"""Nightly apply of approved inbox proposals. Never moves content across projects."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from portable_context.concept import split_frontmatter
from portable_context.inbox import apply_proposal, list_inbox
from portable_context.scan import load_extra_patterns, scan_proposal_text, scan_tree

REVIEW_APPROVED = "approved"


class SyncError(ValueError):
    """User-facing sync failure (scan, git, apply)."""


@dataclass
class SyncResult:
    skipped: str | None = None
    applied: list[Path] = field(default_factory=list)
    skipped_dupes: list[Path] = field(default_factory=list)
    failed: list[tuple[Path, str]] = field(default_factory=list)
    committed: bool = False
    message: str = ""


def is_instance_root(path: Path) -> bool:
    """True when ``context.yaml`` marks a private instance (not the public template)."""
    return (Path(path) / "context.yaml").is_file()


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def fingerprint(title: str, body: str) -> str:
    norm = _norm_text(f"{title}\n{body}")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:20]


def near_identical(a_title: str, a_body: str, b_title: str, b_body: str) -> bool:
    """True when two entries are the same text or one contains the other (long overlap)."""
    a = _norm_text(f"{a_title}\n{a_body}")
    b = _norm_text(f"{b_title}\n{b_body}")
    if not a or not b:
        return False
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    if shorter in longer and len(shorter) >= 40:
        return True
    return fingerprint(a_title, a_body) == fingerprint(b_title, b_body)


def _existing_concept_texts(root: Path) -> list[tuple[str, str]]:
    from portable_context.concept import iter_on_disk_concepts

    out: list[tuple[str, str]] = []
    for concept in iter_on_disk_concepts(root):
        out.append((concept.title or "", concept.body or ""))
    return out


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


def _git_identity_args() -> list[str]:
    """Use an explicit identity in CI so commit does not depend on host config."""
    if os.environ.get("GITHUB_ACTIONS", "").strip() == "true":
        return [
            "-c",
            "user.name=github-actions[bot]",
            "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
        ]
    name = os.environ.get("GIT_AUTHOR_NAME") or os.environ.get("PCTX_GIT_NAME")
    email = os.environ.get("GIT_AUTHOR_EMAIL") or os.environ.get("PCTX_GIT_EMAIL")
    args: list[str] = []
    if name:
        args.extend(["-c", f"user.name={name}"])
    if email:
        args.extend(["-c", f"user.email={email}"])
    return args


def _commit_if_needed(root: Path, message: str) -> bool:
    if not _git_available(root):
        return False
    status = _git(root, ["status", "--porcelain"])
    if status.returncode != 0 or not (status.stdout or "").strip():
        return False
    add = _git(root, ["add", "-A"])
    if add.returncode != 0:
        raise SyncError(f"git add failed: {(add.stderr or add.stdout).strip()}")
    ident = _git_identity_args()
    commit = _git(root, [*ident, "commit", "-m", message])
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
    extra = load_extra_patterns(root)
    pre = scan_tree(root)
    if pre:
        listing = "\n".join(f.format() for f in pre)
        raise SyncError("privacy scan failed; refuse to sync:\n" + listing)

    approved = list_approved(root, project=project)
    result = SyncResult()
    if not approved:
        result.message = "sync: no approved inbox proposals"
        return result

    existing = _existing_concept_texts(root)
    batch_seen: list[tuple[str, str]] = []
    extra = load_extra_patterns(root)
    for path in approved:
        meta, body = _proposal_text(path)
        findings = scan_proposal_text(path.read_text(encoding="utf-8"), origin=path, extra=extra)
        if findings:
            listing = "\n".join(f.format() for f in findings)
            raise SyncError(
                "privacy scan failed; refuse to sync:\n" + listing
            )
        title = str(meta.get("title") or "")
        if any(near_identical(title, body, t, b) for t, b in existing + batch_seen):
            result.skipped_dupes.append(path)
            continue
        try:
            dest = apply_proposal(root, path)
        except (ValueError, SyncError) as exc:
            result.failed.append((path, str(exc)))
            continue
        result.applied.append(dest)
        batch_seen.append((title, body))
        existing.append((title, body))

    if result.failed and not result.applied:
        msgs = "; ".join(f"{p.name}: {err}" for p, err in result.failed)
        raise SyncError(f"sync failed to apply any approved proposal: {msgs}")

    post = scan_tree(root)
    if post:
        listing = "\n".join(f.format() for f in post)
        raise SyncError("privacy scan failed; refuse to commit:\n" + listing)

    n = len(result.applied)
    d = len(result.skipped_dupes)
    message = f"pctx sync: apply {n} approved inbox proposal(s)"
    if d:
        message += f" ({d} near-duplicate skipped)"
    result.message = message
    if commit and n:
        result.committed = _commit_if_needed(root, message)
    return result
