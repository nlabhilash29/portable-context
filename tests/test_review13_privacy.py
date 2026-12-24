"""Review #13: supersede cannot move a concept between bundles."""

from __future__ import annotations

from pathlib import Path

import pytest

from portable_context.bundle import load_manifest, save_manifest
from portable_context.compile import core_markdown
from portable_context.concept import split_frontmatter
from portable_context.inbox import apply_proposal, propose

MOVE_MSG = "supersede cannot move content between bundles; propose a new concept instead"


def _lesson_md(
    *,
    ident: str,
    title: str,
    canary: str,
    project: str | None = None,
    privacy: str = "instance_only",
    core: bool = True,
) -> str:
    project_line = f"project: {project}\n" if project else ""
    return (
        "---\n"
        f"type: lesson\nid: {ident}\ntitle: {title}\n"
        f"permalink: {ident.replace('.', '-')}\n"
        f"{project_line}"
        f"status: active\nprivacy: {privacy}\n"
        "generated: false\nverified: true\n"
        f"core: {'true' if core else 'false'}\n"
        "---\n\n"
        "## Observations\n\n"
        f"{canary}\n"
    )


def test_untagged_supersede_of_instance_only_atlas_lesson_stays_in_atlas(
    jordan: Path,
) -> None:
    man = load_manifest(jordan, "atlas")
    man.privacy = "instance_only"
    save_manifest(jordan, man)

    canary = "AtlasSupersedeCanaryXYZ"
    old = jordan / "projects" / "atlas" / "knowledge" / "lesson.atlas-secret.md"
    old.parent.mkdir(parents=True, exist_ok=True)
    old.write_text(
        _lesson_md(ident="lesson.atlas-secret", title="Secret", canary=canary),
        encoding="utf-8",
    )
    assert canary not in core_markdown(jordan)

    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.atlas-replaced",
            "title": "Replaced secret",
            "core": True,
            "privacy": "instance_only",
            "supersedes": ["lesson.atlas-secret"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    dest = apply_proposal(jordan, proposal)
    assert dest == (
        jordan / "projects" / "atlas" / "knowledge" / "lesson.atlas-replaced.md"
    )
    assert dest.is_file()
    assert not (jordan / "lessons" / "lesson.atlas-replaced.md").exists()
    assert not old.exists()
    meta, body = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta.get("project") == "atlas"
    assert canary in body
    assert canary not in core_markdown(jordan)


def test_tag_onboarding_over_atlas_concept_is_refused(jordan: Path) -> None:
    old = jordan / "projects" / "atlas" / "knowledge" / "lesson.atlas-owned.md"
    old.parent.mkdir(parents=True, exist_ok=True)
    before = _lesson_md(
        ident="lesson.atlas-owned",
        title="Atlas owned",
        canary="AtlasOwnedCanaryXYZ",
        privacy="public_ok",
    )
    old.write_text(before, encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.onboard-steal",
            "title": "Steal",
            "project": "onboarding",
            "supersedes": ["lesson.atlas-owned"],
        },
        body="Must not move atlas into onboarding.\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match=MOVE_MSG):
        apply_proposal(jordan, proposal)
    assert old.read_text(encoding="utf-8") == before
    assert not (
        jordan / "projects" / "onboarding" / "knowledge" / "lesson.onboard-steal.md"
    ).exists()
    assert not (jordan / "archive").exists() or not any(
        (jordan / "archive").rglob("*.md")
    )


def test_tag_atlas_over_shared_profile_tools_is_refused(jordan: Path) -> None:
    tools = jordan / "profile" / "tools-and-environment.md"
    before = tools.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "fact",
            "id": "fact.atlas-tools",
            "title": "Tools in atlas",
            "project": "atlas",
            "supersedes": ["profile.tools"],
        },
        body="Must not pull shared tools into atlas.\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match=MOVE_MSG):
        apply_proposal(jordan, proposal)
    assert tools.read_text(encoding="utf-8") == before
    assert not (
        jordan / "projects" / "atlas" / "knowledge" / "fact.atlas-tools.md"
    ).exists()
    assert not (jordan / "archive").exists() or not any(
        (jordan / "archive").rglob("*.md")
    )


def test_untagged_supersede_of_invalid_slug_tag_stays_hidden_or_refused(
    jordan: Path,
) -> None:
    canary = "BadSlugSupersedeCanaryXYZ"
    old = jordan / "lessons" / "lesson.bad-slug.md"
    old.parent.mkdir(parents=True, exist_ok=True)
    before = _lesson_md(
        ident="lesson.bad-slug",
        title="Hidden slug",
        canary=canary,
        project="Bad.Slug",
        privacy="public_ok",
    )
    old.write_text(before, encoding="utf-8")
    assert canary not in core_markdown(jordan)

    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.bad-slug-next",
            "title": "Next hidden",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["lesson.bad-slug"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    try:
        dest = apply_proposal(jordan, proposal)
    except ValueError:
        assert old.read_text(encoding="utf-8") == before
        assert not (jordan / "lessons" / "lesson.bad-slug-next.md").exists()
        assert not (jordan / "archive").exists() or not any(
            (jordan / "archive").rglob("*.md")
        )
        assert canary not in core_markdown(jordan)
        return
    meta, _ = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta.get("project") == "Bad.Slug"
    assert canary not in core_markdown(jordan)
