"""Review #14: HIDDEN owner_of; pull --path refuses symlinks before resolve."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.bundle import OwnerKind, owner_of
from portable_context.cli import main
from portable_context.compile import core_markdown
from portable_context.concept import load_concepts, split_frontmatter
from portable_context.inbox import apply_proposal, propose


def _loose_lesson(*, ident: str, canary: str) -> str:
    return (
        "---\n"
        f"type: lesson\nid: {ident}\ntitle: Loose\n"
        f"permalink: {ident.replace('.', '-')}\n"
        "status: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\ncore: true\n"
        "---\n\n"
        "## Observations\n\n"
        f"{canary}\n"
    )


def _write_loose(jordan: Path, *, ident: str, canary: str) -> Path:
    loose = jordan / "projects" / "orphan.md"
    loose.write_text(_loose_lesson(ident=ident, canary=canary), encoding="utf-8")
    meta, _ = split_frontmatter(loose.read_text(encoding="utf-8"))
    assert owner_of(jordan, loose, meta).kind is OwnerKind.HIDDEN
    assert ident not in {c.id for c in load_concepts(jordan)}
    assert canary not in core_markdown(jordan)
    return loose


def test_untagged_supersede_of_loose_projects_file_is_refused(jordan: Path) -> None:
    canary = "CANARYLOOSE"
    loose = _write_loose(jordan, ident="lesson.loose-orphan", canary=canary)
    before = loose.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.loose-promoted",
            "title": "Promoted",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["lesson.loose-orphan"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="hidden concept cannot be moved"):
        apply_proposal(jordan, proposal)
    assert loose.read_text(encoding="utf-8") == before
    assert not (jordan / "lessons" / "lesson.loose-promoted.md").exists()
    assert not (jordan / "archive").exists() or not any(
        (jordan / "archive").rglob("*.md")
    )
    assert canary not in core_markdown(jordan)
    assert "lesson.loose-promoted" not in {c.id for c in load_concepts(jordan)}


def test_tagged_supersede_of_loose_projects_file_is_refused(jordan: Path) -> None:
    canary = "CANARYLOOSE"
    loose = _write_loose(jordan, ident="lesson.loose-tagged", canary=canary)
    before = loose.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.loose-atlas",
            "title": "Atlas steal",
            "project": "atlas",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["lesson.loose-tagged"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="hidden concept cannot be moved"):
        apply_proposal(jordan, proposal)
    assert loose.read_text(encoding="utf-8") == before
    assert not (
        jordan / "projects" / "atlas" / "knowledge" / "lesson.loose-atlas.md"
    ).exists()
    assert not (jordan / "lessons" / "lesson.loose-atlas.md").exists()
    assert not (jordan / "archive").exists() or not any(
        (jordan / "archive").rglob("*.md")
    )
    assert canary not in core_markdown(jordan)


def test_tagged_update_of_loose_projects_file_is_refused(jordan: Path) -> None:
    canary = "CANARYLOOSE"
    loose = _write_loose(jordan, ident="lesson.loose-update", canary=canary)
    before = loose.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.loose-update",
            "title": "Moved?",
            "project": "atlas",
        },
        body=f"## Observations\n\n{canary}\n",
        action="update",
    )
    with pytest.raises(ValueError, match="hidden concept cannot be moved"):
        apply_proposal(jordan, proposal)
    assert loose.read_text(encoding="utf-8") == before
    assert canary not in core_markdown(jordan)


def test_pull_path_symlink_skip_install_refuses(jordan: Path, tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(jordan)
    assert not (jordan / "CORE.md").exists()
    result = CliRunner().invoke(
        main, ["pull", "--path", str(link), "--skip-install"]
    )
    assert result.exit_code != 0
    blob = (result.output + (result.stderr or "") + str(result.exception or "")).lower()
    assert "symlink" in blob
    assert not (jordan / "CORE.md").exists()
