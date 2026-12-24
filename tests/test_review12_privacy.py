"""Review #12: tagged apply cannot rewrite existing concepts onto an unknown slug."""

from __future__ import annotations

import pytest

from portable_context.compile import core_markdown
from portable_context.inbox import apply_proposal, propose


def test_existing_lesson_id_refuses_unknown_project_ghost(jordan: Path) -> None:
    ctx = jordan / "projects" / "atlas" / "context.md"
    before = ctx.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={"type": "lesson", "id": "project.atlas", "title": "Ghost lesson"},
        body="Must not rewrite atlas in place.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="unknown project 'ghost'"):
        apply_proposal(jordan, proposal, project="ghost")
    assert ctx.read_text(encoding="utf-8") == before
    assert not (jordan / "projects" / "ghost").exists()
    assert "project: ghost" not in ctx.read_text(encoding="utf-8")


def test_existing_type_project_id_refuses_unknown_project_ghost(jordan: Path) -> None:
    ctx = jordan / "projects" / "atlas" / "context.md"
    before = ctx.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={"type": "project", "id": "project.atlas", "title": "Ghost project"},
        body="Must not retag atlas.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="unknown project 'ghost'"):
        apply_proposal(jordan, proposal, project="ghost")
    assert ctx.read_text(encoding="utf-8") == before
    assert not (jordan / "projects" / "ghost").exists()


def test_profile_tools_update_with_ghost_leaves_core_untouched(jordan: Path) -> None:
    tools = jordan / "profile" / "tools-and-environment.md"
    raw = tools.read_text(encoding="utf-8")
    raw = raw.replace("core: false", "core: true", 1)
    if "TOOLSMARK" not in raw:
        raw = raw.rstrip() + "\n\nTOOLSMARK\n"
    tools.write_text(raw, encoding="utf-8")
    before = tools.read_text(encoding="utf-8")
    assert "TOOLSMARK" in core_markdown(jordan)
    proposal = propose(
        jordan,
        meta={
            "type": "preference",
            "id": "profile.tools",
            "title": "Tools and environment",
        },
        body="Must not pull tools out of CORE.\n",
        action="update",
    )
    with pytest.raises(ValueError, match="unknown project 'ghost'|propose a new concept"):
        apply_proposal(jordan, proposal, project="ghost")
    assert tools.read_text(encoding="utf-8") == before
    assert "project: ghost" not in tools.read_text(encoding="utf-8")
    assert "TOOLSMARK" in core_markdown(jordan)


def test_empty_project_folder_is_not_listable_for_tagged_apply(jordan: Path) -> None:
    hollow = jordan / "projects" / "hollow"
    hollow.mkdir()
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.hollow",
            "title": "Hollow",
            "project": "hollow",
        },
        body="No partial bundle.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="unknown project 'hollow'"):
        apply_proposal(jordan, proposal)
    assert not (hollow / "knowledge").exists()
    assert not (hollow / "context.md").exists()
    assert list(hollow.iterdir()) == []
