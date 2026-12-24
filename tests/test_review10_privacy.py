"""Review #10: ignore dotfiles, project-tagged apply, loose projects/ files."""

from __future__ import annotations

from pathlib import Path

import pytest

from portable_context.bundle import (
    _git_match,
    is_path_ignored,
    load_manifest,
    save_manifest,
)
from portable_context.compile import compile_instance, core_markdown
from portable_context.concept import destination_for, load_concepts
from portable_context.inbox import apply_proposal, propose
from portable_context.mcp_tools import read_note, search_context
from portable_context.scan import scan_tree


def _concept_md(*, typ: str, ident: str, title: str, canary: str, project: str | None = None) -> str:
    project_line = f"project: {project}\n" if project else ""
    return (
        "---\n"
        f"type: {typ}\nid: {ident}\ntitle: {title}\n"
        f"permalink: {ident.replace('.', '-')}\n"
        f"{project_line}"
        "status: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\ncore: true\n"
        "---\n\n"
        "## Observations\n\n"
        f"{canary}\n"
    )


def test_pctxignore_matches_root_and_bundle_dotfiles(jordan: Path) -> None:
    assert _git_match(".private.md", ".private.md")
    assert _git_match(".secret.md", ".secret.md")
    assert not _git_match(".private.md", "private.md")

    private_canary = "RootDotfileCanaryXYZ"
    private = jordan / ".private.md"
    private.write_text(
        _concept_md(typ="fact", ident="fact.private-dot", title="Private", canary=private_canary),
        encoding="utf-8",
    )
    (jordan / ".pctxignore").write_text(".private.md\n", encoding="utf-8")

    bundle_dot_canary = "BundleDotfileCanaryXYZ"
    bundle_dot = jordan / "projects" / "atlas" / ".secret.md"
    bundle_dot.write_text(
        _concept_md(
            typ="fact", ident="fact.dot-bundle", title="Dotfile", canary=bundle_dot_canary
        ),
        encoding="utf-8",
    )
    (jordan / "projects" / "atlas" / ".pctxignore").write_text(".secret.md\n", encoding="utf-8")

    assert is_path_ignored(jordan, private)
    assert is_path_ignored(jordan, bundle_dot)
    names = {c.path.name for c in load_concepts(jordan)}
    assert ".private.md" not in names
    assert ".secret.md" not in names
    core = core_markdown(jordan)
    assert private_canary not in core
    assert bundle_dot_canary not in core
    for kwargs in ({}, {"http": True}, {"allow_cross_project": True}):
        assert search_context(jordan, private_canary, **kwargs) == []
        assert search_context(jordan, bundle_dot_canary, **kwargs) == []
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "fact-private-dot", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "fact-dot-bundle", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, ".private.md", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "projects/atlas/.secret.md", **kwargs)


def test_project_tagged_proposal_writes_into_bundle_not_shared_core(
    jordan: Path,
) -> None:
    lesson_dest = destination_for(
        {"type": "lesson", "id": "lesson.tagged-atlas", "project": "atlas"}, jordan
    )
    assert lesson_dest.as_posix().endswith("projects/atlas/knowledge/lesson.tagged-atlas.md")
    fact_dest = destination_for(
        {"type": "fact", "id": "fact.tagged-atlas", "project": "atlas"}, jordan
    )
    assert fact_dest.as_posix().endswith("projects/atlas/knowledge/fact.tagged-atlas.md")
    decision_dest = destination_for(
        {"type": "decision", "id": "decision.tagged-atlas", "project": "atlas"}, jordan
    )
    assert decision_dest.as_posix().endswith(
        "projects/atlas/decisions/decision.tagged-atlas.md"
    )
    untagged = destination_for({"type": "lesson", "id": "lesson.shared"}, jordan)
    assert untagged.as_posix().endswith("lessons/lesson.shared.md")

    man = load_manifest(jordan, "onboarding")
    man.privacy = "instance_only"
    save_manifest(jordan, man)

    apply_canary = "AppliedLessonCanaryXYZ"
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.onboard-tagged",
            "title": "Onboard lesson",
            "project": "onboarding",
            "privacy": "instance_only",
            "core": True,
        },
        body=f"## Observations\n\n{apply_canary}\n",
        harness="manual",
        action="add",
    )
    written = apply_proposal(jordan, proposal)
    assert written == jordan / "projects" / "onboarding" / "knowledge" / "lesson.onboard-tagged.md"
    assert written.is_file()
    assert not (jordan / "lessons" / "lesson.onboard-tagged.md").exists()

    leaked_canary = "LeakedLessonCanaryXYZ"
    leaked = jordan / "lessons" / "lesson.leaked-onboard.md"
    leaked.parent.mkdir(parents=True, exist_ok=True)
    leaked.write_text(
        _concept_md(
            typ="lesson",
            ident="lesson.leaked-onboard",
            title="Leaked",
            canary=leaked_canary,
            project="onboarding",
        ),
        encoding="utf-8",
    )
    core = core_markdown(jordan)
    assert apply_canary not in core
    assert leaked_canary not in core
    for kwargs in ({"http": True}, {"http": True, "allow_cross_project": True}):
        assert search_context(jordan, apply_canary, **kwargs) == []
        assert search_context(jordan, leaked_canary, **kwargs) == []
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "lesson-onboard-tagged", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "lesson-leaked-onboard", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "lessons/lesson.leaked-onboard.md", **kwargs)


def test_loose_file_under_projects_is_never_core_and_scan_reports(
    jordan: Path,
) -> None:
    canary = "LooseProjectCanaryXYZ"
    loose = jordan / "projects" / "orphan.md"
    loose.write_text(
        _concept_md(typ="fact", ident="fact.orphan", title="Orphan", canary=canary),
        encoding="utf-8",
    )
    names = {c.path.name for c in load_concepts(jordan)}
    assert "orphan.md" not in names
    core = core_markdown(jordan)
    assert canary not in core
    compile_instance(jordan)
    assert canary not in (jordan / "CORE.md").read_text(encoding="utf-8")
    findings = scan_tree(jordan)
    assert any(f.rule == "loose_project" and "orphan.md" in f.message for f in findings)
    for kwargs in ({}, {"http": True}, {"allow_cross_project": True}):
        assert search_context(jordan, canary, **kwargs) == []
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "fact-orphan", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "projects/orphan.md", **kwargs)
    index = jordan / "projects" / "_index.md"
    assert index.is_file()
    assert not any(
        f.rule == "loose_project" and f.path.resolve() == index.resolve() for f in findings
    )
