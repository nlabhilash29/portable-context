"""Review #2: symlink bundle dirs, ignore listing, atomic import, pins."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    import_bundle,
    list_project_slugs,
    load_manifest,
    pull_projects,
    save_manifest,
)
from portable_context.cli import main
from portable_context.mcp_tools import get_project_context, list_projects

from tests.test_review1_privacy import _blob


def test_symlinked_bundle_dir_does_not_leak_denied(jordan: Path, tmp_path: Path) -> None:
    canary = "DeniedOnboardingCanaryXYZ"
    onboard = jordan / "projects" / "onboarding" / "context.md"
    onboard.write_text(onboard.read_text(encoding="utf-8") + f"\n\n{canary}\n", encoding="utf-8")
    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [onboarding]"
        ),
        encoding="utf-8",
    )
    atlas = jordan / "projects" / "atlas"
    shutil.rmtree(atlas)
    atlas.symlink_to("onboarding")

    assert "atlas" not in list_project_slugs(jordan)
    dest = tmp_path / "out"
    with pytest.raises(BundleError):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert canary not in _blob(dest)
    with pytest.raises((FileNotFoundError, PermissionError, BundleError)):
        get_project_context(jordan, "atlas")


def test_symlinked_projects_dir_is_skipped(jordan: Path, tmp_path: Path) -> None:
    real = jordan / "projects"
    moved = jordan / "projects-real"
    real.rename(moved)
    real.symlink_to(moved.name)
    assert list_project_slugs(jordan) == []
    with pytest.raises(BundleError):
        pull_projects(jordan, ["atlas"], tmp_path / "out")
    with pytest.raises((FileNotFoundError, PermissionError, BundleError)):
        get_project_context(jordan, "atlas")


def test_bundle_symlink_outside_instance_is_skipped(jordan: Path, tmp_path: Path) -> None:
    outside = tmp_path / "evil"
    outside.mkdir()
    (outside / "context.md").write_text(
        "---\ntype: project\nid: project.evil\ntitle: Evil\n"
        "permalink: project-evil\nstatus: active\nprivacy: public_ok\n"
        "---\n\nOutsideInstanceCanaryXYZ\n",
        encoding="utf-8",
    )
    atlas = jordan / "projects" / "atlas"
    shutil.rmtree(atlas)
    atlas.symlink_to(outside)
    assert "atlas" not in list_project_slugs(jordan)
    dest = tmp_path / "out"
    with pytest.raises(BundleError):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert "OutsideInstanceCanaryXYZ" not in _blob(dest)


def test_symlinked_manifest_omits_bundle(jordan: Path, tmp_path: Path) -> None:
    evil = tmp_path / "evil-manifest.yaml"
    evil.write_text(
        "slug: atlas\ntitle: Evil\nprivacy: public_ok\nattach: []\n",
        encoding="utf-8",
    )
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    man.unlink()
    man.symlink_to(evil)
    assert "atlas" not in list_project_slugs(jordan)
    with pytest.raises(BundleError, match="unreadable"):
        load_manifest(jordan, "atlas")
    dest = tmp_path / "out"
    with pytest.raises(BundleError):
        pull_projects(jordan, ["atlas"], dest)


def test_symlinked_context_md_omits_bundle(jordan: Path, tmp_path: Path) -> None:
    outside = tmp_path / "leaked-context.md"
    outside.write_text("LeakedContextCanaryXYZ\n", encoding="utf-8")
    ctx = jordan / "projects" / "atlas" / "context.md"
    ctx.unlink()
    ctx.symlink_to(outside)
    assert "atlas" not in list_project_slugs(jordan)
    dest = tmp_path / "out"
    with pytest.raises(BundleError):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert "LeakedContextCanaryXYZ" not in _blob(dest)


def test_deny_projects_is_casefold(jordan: Path) -> None:
    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [ONBOARDING]"
        ),
        encoding="utf-8",
    )
    assert "onboarding" not in list_project_slugs(jordan)
    with pytest.raises((FileNotFoundError, PermissionError, BundleError)):
        get_project_context(jordan, "onboarding")


def test_ignored_bundles_dropped_from_list_and_attach(jordan: Path) -> None:
    (jordan / ".pctxignore").write_text("projects/atlas\n", encoding="utf-8")
    dest_manifest = load_manifest(jordan, "onboarding")
    dest_manifest.attach = ["atlas"]
    save_manifest(jordan, dest_manifest)
    assert "atlas" not in list_project_slugs(jordan)
    assert all(row["slug"] != "atlas" for row in list_projects(jordan))
    onboard = next(row for row in list_projects(jordan) if row["slug"] == "onboarding")
    assert "atlas" not in onboard["attach"]
    payload = get_project_context(jordan, "onboarding")
    assert "atlas" not in payload["manifest"]["attach"]


def test_multi_bundle_import_preflight_is_atomic(jordan: Path, tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    (tree / "aaa").mkdir(parents=True)
    (tree / "aaa" / "README.md").write_text("# Aaa\n\nFine notes.\n", encoding="utf-8")
    (tree / "atlas").mkdir()
    (tree / "atlas" / "README.md").write_text("# Atlas import\n\nFine notes.\n", encoding="utf-8")
    result = CliRunner().invoke(
        main, ["import", "--from", str(tree), "--path", str(jordan)]
    )
    assert result.exit_code != 0
    assert not (jordan / "projects" / "aaa").exists()
    leftover = list((jordan / "projects").glob(".import-*"))
    assert leftover == []


def test_import_default_instance_only_tells_how_to_opt_in(
    jordan: Path, tmp_path: Path
) -> None:
    src = tmp_path / "fresh"
    src.mkdir()
    (src / "README.md").write_text("# Fresh\n\nImported notes.\n", encoding="utf-8")
    dest = import_bundle(jordan, src, "fresh-lab", force=True)
    man = yaml.safe_load((dest / "manifest.yaml").read_text(encoding="utf-8"))
    assert man["privacy"] == "instance_only"
    path = (man.get("source") or {}).get("path", "")
    assert path == "fresh"
    assert "/" not in str(path)
    with pytest.raises(BundleError, match=r"privacy: public_ok"):
        pull_projects(jordan, ["fresh-lab"], tmp_path / "out")


def test_readme_pins_main_not_missing_tag() -> None:
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "@v0.1.0" not in readme
    assert "portable-context@main" in readme or "@main" in readme
