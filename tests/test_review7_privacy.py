"""Review #7: privacy refuse deletes host copies that embedded an attached slug."""

from __future__ import annotations

from pathlib import Path

import pytest

from portable_context.bundle import (
    BundleError,
    link_projects,
    load_manifest,
    pull_projects,
    save_manifest,
)


def test_privacy_refuse_removes_attached_copies_in_host_outputs(
    jordan: Path, tmp_path: Path
) -> None:
    link_projects(jordan, "onboarding", "atlas")
    dest = tmp_path / "out"
    pull_projects(
        jordan,
        ["atlas"],
        dest,
        harnesses=[
            "cursor",
            "claude-project",
            "chatgpt-project",
            "grok",
            "grok-bot",
        ],
    )
    claude = dest / "claude-project" / "atlas" / "instructions.md"
    chatgpt = dest / "chatgpt-project" / "atlas" / "instructions.txt"
    grok = dest / "grok-project" / "atlas" / "instructions.md"
    skill = dest / "skills" / "atlas" / "SKILL.md"
    render_gpt = dest / "render" / "chatgpt-atlas.txt"
    render_claude = dest / "render" / "claude-project-atlas.md"
    for path in (claude, chatgpt, grok, skill, render_gpt, render_claude):
        assert path.is_file(), path
        text = path.read_text(encoding="utf-8")
        assert "# Portable Context — " in text
        header_line = next(
            line for line in text.splitlines() if line.startswith("# Portable Context — ")
        )
        names = [n.strip() for n in header_line.split("—", 1)[1].split(",")]
        assert "onboarding" in names
        assert "atlas" in names
    user = dest / "claude-project" / "atlas" / "keep.md"
    user.write_text("UserAtlasKeepXYZ\n", encoding="utf-8")
    notes = dest / "skills" / "atlas" / "notes.md"
    notes.write_text("UserSkillKeepXYZ\n", encoding="utf-8")

    man = load_manifest(jordan, "onboarding")
    man.privacy = "instance_only"
    save_manifest(jordan, man)

    with pytest.raises(BundleError, match="Re-pull") as exc:
        pull_projects(jordan, ["onboarding"], dest)
    msg = str(exc.value)
    assert "stale dest outputs" in msg
    assert "claude-project/atlas/instructions.md" in msg
    assert "chatgpt-project/atlas/instructions.txt" in msg
    assert "grok-project/atlas/instructions.md" in msg
    assert "skills/atlas/SKILL.md" in msg
    assert "render/chatgpt-atlas.txt" in msg
    assert "render/claude-project-atlas.md" in msg
    assert not claude.exists()
    assert not chatgpt.exists()
    assert not grok.exists()
    assert not skill.exists()
    assert not render_gpt.exists()
    assert not render_claude.exists()
    assert user.read_text(encoding="utf-8") == "UserAtlasKeepXYZ\n"
    assert notes.read_text(encoding="utf-8") == "UserSkillKeepXYZ\n"
    files_dir = dest / "claude-project" / "atlas" / "files"
    assert files_dir.is_dir()
