"""Review #5: folder-name slugs, staged pull, unresolved symlink ancestors."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    Manifest,
    load_manifest,
    pull_projects,
    refuse_symlinks,
    save_manifest,
)
from portable_context.cli import main
from portable_context.initcmd import create_private_github_repo, init_instance


def _tree_bytes(root: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not root.exists():
        return out
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            out[rel] = b"LINK:" + str(path.readlink()).encode("utf-8")
        elif path.is_file():
            out[rel] = path.read_bytes()
    return out


def test_manifest_slug_field_cannot_hijack_atlas(jordan: Path) -> None:
    atlas_path = jordan / "projects" / "atlas" / "manifest.yaml"
    atlas_before = atlas_path.read_text(encoding="utf-8")
    onboarding_man = jordan / "projects" / "onboarding" / "manifest.yaml"
    onboarding_man.write_text(
        "slug: atlas\ntitle: Hijack\nprivacy: instance_only\nattach: []\n",
        encoding="utf-8",
    )
    loaded = load_manifest(jordan, "onboarding")
    assert loaded.slug == "onboarding"
    assert loaded.privacy.strip().casefold() != "public_ok"
    save_manifest(jordan, loaded)
    assert atlas_path.read_text(encoding="utf-8") == atlas_before
    assert load_manifest(jordan, "atlas").slug == "atlas"
    assert yaml.safe_load(onboarding_man.read_text(encoding="utf-8"))["slug"] == "onboarding"


def test_save_manifest_refuses_path_escape_slug(jordan: Path) -> None:
    for bad in ("../../escaped", "/tmp/escaped", "foo/bar", r"foo\bar", ".."):
        with pytest.raises(BundleError, match="slug"):
            save_manifest(
                jordan,
                Manifest(slug=bad, title="X", privacy="public_ok"),
            )
    assert not (jordan.parent / "escaped").exists()
    assert not (jordan / "escaped").exists()
    assert not (jordan / "projects" / "escaped").exists()


def test_failed_pull_leaves_dest_byte_for_byte(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    extra = dest / "claude-project" / "atlas" / "user-notes.md"
    extra.write_text("UserKeepCanaryXYZ\n", encoding="utf-8")
    before = _tree_bytes(dest)
    token = "sk-proj-" + ("efgh" * 8)
    leak = jordan / "projects" / "atlas" / "knowledge" / "keys.md"
    leak.write_text(f"# Keys\n\ndo not ship {token}\n", encoding="utf-8")
    with pytest.raises(BundleError, match="privacy scan failed"):
        pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    assert _tree_bytes(dest) == before
    missing = tmp_path / "fresh-dest"
    with pytest.raises(BundleError, match="privacy scan failed"):
        pull_projects(jordan, ["atlas"], missing, harnesses=["claude-project"])
    assert not missing.exists()


def test_pull_keeps_user_files_in_harness_folder(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    user = dest / "skills" / "atlas" / "notes.md"
    user.parent.mkdir(parents=True)
    user.write_text("UserSkillCanaryXYZ\n", encoding="utf-8")
    pull_projects(jordan, ["atlas"], dest, harnesses=["grok-bot"])
    assert user.read_text(encoding="utf-8") == "UserSkillCanaryXYZ\n"
    assert (dest / "skills" / "atlas" / "SKILL.md").is_file()


def test_refused_pull_removes_stale_generated_outputs(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    user = dest / "claude-project" / "atlas" / "keep.md"
    user.write_text("KeepMeXYZ\n", encoding="utf-8")
    man = load_manifest(jordan, "atlas")
    man.privacy = "instance_only"
    save_manifest(jordan, man)
    with pytest.raises(BundleError, match="stale dest outputs") as exc:
        pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    assert "instance_only" in str(exc.value) or "public_ok" in str(exc.value)
    assert not (dest / "claude-project" / "atlas" / "instructions.md").exists()
    assert not (dest / "claude-project" / "atlas" / "files").exists()
    assert user.is_file()
    assert user.read_text(encoding="utf-8") == "KeepMeXYZ\n"


def test_refuse_unresolved_root_dest_and_ancestors(jordan: Path, tmp_path: Path) -> None:
    linked = tmp_path / "linked-instance"
    linked.symlink_to(jordan)
    with pytest.raises(BundleError, match="symlink"):
        refuse_symlinks(linked)
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(linked, ["atlas"], tmp_path / "out")

    dest_real = tmp_path / "destreal"
    dest_real.mkdir()
    dest_link = tmp_path / "destlink"
    dest_link.symlink_to(dest_real)
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["atlas"], dest_link)

    wrap_real = tmp_path / "wrapreal"
    wrap_real.mkdir()
    wrap = tmp_path / "wraplink"
    wrap.symlink_to(wrap_real)
    nested = wrap / "nested-dest"
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["atlas"], nested)

    result = CliRunner().invoke(
        main, ["pull", "atlas", "--path", str(linked), "--dest", str(tmp_path / "cli-out")]
    )
    assert result.exit_code != 0
    blob = (result.output + (result.stderr or "") + str(result.exception or "")).lower()
    assert "symlink" in blob


def test_init_github_aborts_before_gh_on_git_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(list(cmd))
        if cmd and cmd[0] == "git" and "rev-parse" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        if cmd and cmd[0] == "git" and "commit" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="commit failed")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("portable_context.initcmd.shutil.which", lambda *_a, **_k: "/usr/bin/gh")
    monkeypatch.setattr("portable_context.initcmd.subprocess.run", fake_run)
    dest = tmp_path / "inst-gh-fail"
    dest.mkdir()
    (dest / "context.yaml").write_text("name: x\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="git commit failed"):
        create_private_github_repo(dest, "you/my-context")
    assert not any(c and c[0] == "gh" for c in calls)


def test_grok_bot_skill_frontmatter_is_safe_yaml(jordan: Path, tmp_path: Path) -> None:
    man = load_manifest(jordan, "atlas")
    man.title = 'Atlas: ship "it"\n- not a list'
    save_manifest(jordan, man)
    dest = tmp_path / "bot"
    pull_projects(jordan, ["atlas"], dest, harnesses=["grok-bot"])
    text = (dest / "skills" / "atlas" / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---")
    _, rest = text.split("---", 1)
    header, body = rest.split("---", 1)
    data = yaml.safe_load(header)
    assert data["name"] == "atlas"
    assert isinstance(data["description"], str)
    assert "not a list" not in (body or "") or data["description"]
    parsed_ok = yaml.safe_load(header)
    assert parsed_ok["name"] == "atlas"
