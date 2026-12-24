"""Review #9: invalid project dirs never become shared core; dest slug match is bounded."""

from __future__ import annotations

from pathlib import Path

import pytest

from portable_context.bundle import (
    BundleError,
    _contains_slug_section,
    load_manifest,
    project_slug_for,
    pull_projects,
    save_manifest,
)
from portable_context.compile import compile_instance, core_markdown
from portable_context.concept import load_concepts
from portable_context.mcp_tools import list_projects, read_note, search_context
from portable_context.schema import validate_frontmatter
from portable_context.scan import scan_tree


def _archive_concept(root: Path, folder: str, *, canary: str, ident: str) -> Path:
    path = root / "projects" / folder / "leak.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "---\n"
        f"type: fact\nid: {ident}\ntitle: Archive Leak\n"
        f"permalink: {ident.replace('.', '-')}\n"
        "status: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\ncore: true\n"
        "---\n\n"
        "## Observations\n\n"
        f"{canary}\n",
        encoding="utf-8",
    )
    return path


def _inbox_meta(project: str) -> dict:
    return {
        "action": "add",
        "type": "fact",
        "id": "fact.review9",
        "title": "Review 9",
        "project": project,
    }


def test_underscore_archive_folder_never_leaks_to_core_or_serve(
    jordan: Path, tmp_path: Path
) -> None:
    canary = "ArchiveLeakCanaryXYZ"
    path = _archive_concept(jordan, "_archive", canary=canary, ident="fact.archive-leak")
    dotted = _archive_concept(
        jordan, "old.backup", canary="DotFolderCanaryXYZ", ident="fact.dot-leak"
    )
    assert project_slug_for(jordan, path) == "_archive"
    assert project_slug_for(jordan, dotted) == "old.backup"
    index = jordan / "projects" / "_index.md"
    assert project_slug_for(jordan, index) is None
    concepts = load_concepts(jordan)
    assert all(canary not in (c.raw + c.body) for c in concepts)
    assert all("DotFolderCanaryXYZ" not in (c.raw + c.body) for c in concepts)
    slugs = {row["slug"] for row in list_projects(jordan)}
    assert "_archive" not in slugs
    assert "old.backup" not in slugs
    core = core_markdown(jordan)
    assert canary not in core
    assert "DotFolderCanaryXYZ" not in core
    compile_instance(jordan)
    assert canary not in (jordan / "CORE.md").read_text(encoding="utf-8")
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    agents = (dest / "AGENTS.md").read_text(encoding="utf-8")
    assert canary not in agents
    findings = scan_tree(jordan)
    assert any(f.rule == "invalid_slug" and "_archive" in f.message for f in findings)
    assert any(f.rule == "invalid_slug" and "old.backup" in f.message for f in findings)
    for kwargs in ({}, {"http": True}, {"allow_cross_project": True}):
        hits = search_context(jordan, canary, **kwargs)
        assert hits == []
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "fact-archive-leak", **kwargs)
        with pytest.raises((FileNotFoundError, PermissionError)):
            read_note(jordan, "projects/_archive/leak.md", **kwargs)
    assert validate_frontmatter(_inbox_meta("_archive"), inbox=True)
    assert validate_frontmatter(_inbox_meta("Atlas"), inbox=True)
    assert not validate_frontmatter(_inbox_meta("atlas"), inbox=True)
    assert not validate_frontmatter(_inbox_meta("atlas-v2"), inbox=True)


def test_contains_slug_section_does_not_match_prefix_slug(
    jordan: Path, tmp_path: Path
) -> None:
    v2 = (
        "# Portable Context — atlas-v2\n\n"
        "Read `projects/atlas-v2` then `projects/atlas-v2/context.md`.\n"
        "## Project: atlas-v2\n"
    )
    assert _contains_slug_section(v2, "atlas-v2") is True
    assert _contains_slug_section(v2, "atlas") is False
    atlas = "# Portable Context — atlas\n\nSee projects/atlas/context.md\n"
    assert _contains_slug_section(atlas, "atlas") is True
    assert _contains_slug_section(atlas, "atlas-v2") is False
    prefixed = (
        "# Portable Context — onboarding\n\n"
        "Also mentions projects/atlas-v2 and ## Project: Atlas v2\n"
    )
    assert _contains_slug_section(prefixed, "atlas") is False
    assert _contains_slug_section(prefixed, "atlas-v2") is False
    folder = jordan / "projects" / "atlas-v2"
    folder.mkdir()
    (folder / "context.md").write_text(
        "---\n"
        "type: project\nid: project.atlas-v2\ntitle: Atlas v2\n"
        "permalink: project-atlas-v2\nstatus: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\ncore: false\n"
        "---\n\n"
        "AtlasV2KeepXYZ next step.\n",
        encoding="utf-8",
    )
    (folder / "manifest.yaml").write_text(
        "slug: atlas-v2\ntitle: Atlas v2\nprivacy: public_ok\nattach: []\n",
        encoding="utf-8",
    )
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas-v2"], dest)
    agents = dest / "AGENTS.md"
    assert agents.is_file()
    text = agents.read_text(encoding="utf-8")
    assert "atlas-v2" in text
    assert _contains_slug_section(text, "atlas-v2") is True
    assert _contains_slug_section(text, "atlas") is False
    man = load_manifest(jordan, "atlas")
    man.privacy = "instance_only"
    save_manifest(jordan, man)
    with pytest.raises(BundleError, match="instance_only"):
        pull_projects(jordan, ["atlas"], dest)
    assert agents.is_file()
    kept = agents.read_text(encoding="utf-8")
    assert "atlas-v2" in kept
    assert "AtlasV2KeepXYZ" in kept
