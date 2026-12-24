"""Review #6: privacy-refuse cleanup covers every harness and shared workdir files."""

from __future__ import annotations

from pathlib import Path

import pytest

from portable_context.bundle import BundleError, load_manifest, pull_projects, save_manifest


def test_privacy_refuse_removes_shared_workdir_files(
    jordan: Path, tmp_path: Path
) -> None:
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas", "onboarding"], dest)
    agents = dest / "AGENTS.md"
    claude = dest / "CLAUDE.md"
    rule = dest / ".cursor" / "rules" / "portable-context.md"
    assert agents.is_file()
    assert claude.is_file()
    assert rule.is_file()
    assert agents.read_text(encoding="utf-8").startswith("# Portable Context — ")
    hand = dest / "GEMINI.md"
    hand.write_text("# My gemini notes\nnot generated\n", encoding="utf-8")
    notes = dest / "NOTES.md"
    notes.write_text("KeepUserNotesXYZ\n", encoding="utf-8")

    man = load_manifest(jordan, "onboarding")
    man.privacy = "instance_only"
    save_manifest(jordan, man)

    with pytest.raises(BundleError, match="Re-pull") as exc:
        pull_projects(jordan, ["onboarding"], dest)
    msg = str(exc.value)
    assert "AGENTS.md" in msg
    assert "stale dest outputs" in msg
    assert not agents.exists()
    assert not claude.exists()
    assert not rule.exists()
    assert hand.read_text(encoding="utf-8") == "# My gemini notes\nnot generated\n"
    assert notes.read_text(encoding="utf-8") == "KeepUserNotesXYZ\n"


def test_privacy_refuse_removes_all_native_harness_outputs(
    jordan: Path, tmp_path: Path
) -> None:
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest, harnesses=["grok-bot", "claude-project"])
    skill = dest / "skills" / "atlas" / "SKILL.md"
    inst = dest / "claude-project" / "atlas" / "instructions.md"
    files = dest / "claude-project" / "atlas" / "files"
    assert skill.is_file()
    assert inst.is_file()
    assert files.is_dir()
    user = dest / "skills" / "atlas" / "notes.md"
    user.write_text("UserSkillKeepXYZ\n", encoding="utf-8")
    extra = dest / "claude-project" / "atlas" / "keep.md"
    extra.write_text("UserClaudeKeepXYZ\n", encoding="utf-8")

    man = load_manifest(jordan, "atlas")
    man.privacy = "instance_only"
    save_manifest(jordan, man)

    with pytest.raises(BundleError, match="stale dest outputs") as exc:
        pull_projects(jordan, ["atlas"], dest)
    msg = str(exc.value)
    assert "SKILL.md" in msg or "claude-project" in msg
    assert not skill.exists()
    assert not inst.exists()
    assert not files.exists()
    assert user.read_text(encoding="utf-8") == "UserSkillKeepXYZ\n"
    assert extra.read_text(encoding="utf-8") == "UserClaudeKeepXYZ\n"
