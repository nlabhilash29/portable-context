"""Review #11: import uncovered files, on-disk id collisions, missing/invalid project slugs."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.concept import destination_for, load_concepts
from portable_context.inbox import apply_proposal, propose


def test_import_lists_uncovered_files_dry_run_and_real(
    jordan: Path, tmp_path: Path
) -> None:
    src = tmp_path / "src"
    alpha = src / "alpha"
    alpha.mkdir(parents=True)
    (alpha / "context.md").write_text(
        "---\n"
        "type: project\nid: project.alpha\ntitle: Alpha\n"
        "permalink: project-alpha\nstatus: active\nprivacy: instance_only\n"
        "generated: false\nverified: true\n"
        "---\n\nAlpha notes.\n",
        encoding="utf-8",
    )
    (src / "notes.txt").write_text("Root notes stay behind.\n", encoding="utf-8")
    archive = src / "archive-notes"
    archive.mkdir()
    (archive / "old.md").write_text("# Old\n\nNot a bundle.\n", encoding="utf-8")

    dry = CliRunner().invoke(
        main, ["import", "--from", str(src), "--path", str(jordan), "--dry-run"]
    )
    assert dry.exit_code == 0, dry.output
    blob = dry.output + (dry.stderr or "")
    assert "alpha" in blob
    assert "not imported" in blob
    assert "notes.txt" in blob
    assert "archive-notes/old.md" in blob
    assert "--map" in blob
    assert "dry-run: no files written" in blob
    assert not (jordan / "projects" / "alpha").exists()

    real = CliRunner().invoke(main, ["import", "--from", str(src), "--path", str(jordan)])
    assert real.exit_code == 0, real.output
    blob = real.output + (real.stderr or "")
    assert "not imported" in blob
    assert "notes.txt" in blob
    assert "archive-notes/old.md" in blob
    assert "--map" in blob
    dest = jordan / "projects" / "alpha"
    assert (dest / "context.md").is_file()
    knowledge = dest / "knowledge"
    if knowledge.exists():
        names = {p.name for p in knowledge.rglob("*") if p.is_file()}
        assert "notes.txt" not in names
        assert "old.md" not in names


def test_find_by_id_sees_ignored_and_denied_ids(jordan: Path) -> None:
    lesson = jordan / "projects" / "atlas" / "knowledge" / "lesson.ignored-dup.md"
    lesson.parent.mkdir(parents=True, exist_ok=True)
    lesson.write_text(
        "---\n"
        "type: lesson\nid: lesson.ignored-dup\ntitle: Hidden lesson\n"
        "permalink: lesson-ignored-dup\nstatus: active\nprivacy: instance_only\n"
        "generated: false\nverified: true\n"
        "---\n\nHidden body.\n",
        encoding="utf-8",
    )
    (jordan / ".pctxignore").write_text("projects/atlas\n", encoding="utf-8")
    assert "lesson.ignored-dup" not in {c.id for c in load_concepts(jordan)}
    proposal = propose(
        jordan,
        meta={"type": "lesson", "id": "lesson.ignored-dup", "title": "Visible dup"},
        body="Should not fork into lessons/.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="already exists with different content"):
        apply_proposal(jordan, proposal)
    assert lesson.is_file()
    assert "Hidden body" in lesson.read_text(encoding="utf-8")
    assert not (jordan / "lessons" / "lesson.ignored-dup.md").exists()

    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [atlas]"
        ),
        encoding="utf-8",
    )
    (jordan / ".pctxignore").unlink()
    assert "project.atlas" not in {c.id for c in load_concepts(jordan)}
    untagged = propose(
        jordan,
        meta={"type": "project", "id": "project.atlas", "title": "Clone"},
        body="Should not derive a new folder.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="project:"):
        apply_proposal(jordan, untagged)
    assert not (jordan / "projects" / "project.atlas").exists()
    lesson_dup = propose(
        jordan,
        meta={"type": "lesson", "id": "project.atlas", "title": "Clone lesson"},
        body="Should not write lessons/.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="already exists with different content"):
        apply_proposal(jordan, lesson_dup)
    assert not (jordan / "lessons" / "project.atlas.md").exists()


def test_project_tagged_ghost_bundle_is_refused(jordan: Path) -> None:
    with pytest.raises(ValueError, match="projects/ghost/"):
        destination_for(
            {"type": "lesson", "id": "lesson.ghost", "project": "ghost"}, jordan
        )
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.ghost",
            "title": "Ghost",
            "project": "ghost",
        },
        body="No partial bundle.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="pctx import"):
        apply_proposal(jordan, proposal)
    assert not (jordan / "projects" / "ghost").exists()


def test_untagged_type_project_requires_valid_slug(jordan: Path) -> None:
    with pytest.raises(ValueError, match="never derived from id"):
        destination_for({"type": "project", "id": "proj.acme.web"}, jordan)
    proposal = propose(
        jordan,
        meta={"type": "project", "id": "proj.acme.web", "title": "Acme"},
        body="No dotted folder.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="project:"):
        apply_proposal(jordan, proposal)
    assert not (jordan / "projects" / "proj.acme.web").exists()
    tagged = destination_for(
        {"type": "project", "id": "proj.acme.web", "project": "atlas"}, jordan
    )
    assert tagged.as_posix().endswith("projects/atlas/context.md")
