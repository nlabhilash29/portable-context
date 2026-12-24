"""Review #3: global symlink refuse, export allowlist, CORE hide, atomic force import."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    apply_import_plans,
    import_bundle,
    is_exportable,
    load_manifest,
    plan_imports,
    pull_projects,
    refuse_symlinks,
    render_bundle_markdown,
)
from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.mcp_tools import get_core, get_project_context, list_projects
from portable_context.scan import scan_tree

from tests.test_project_bundles import _write_project
from tests.test_review1_privacy import _blob


def _symlink_outside(jordan: Path, rel: str, tmp_path: Path) -> Path:
    target = tmp_path / (Path(rel).name + ".outside")
    target.write_text("OutsideCanaryXYZ\n", encoding="utf-8")
    path = jordan / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_dir() and not path.is_symlink():
            raise AssertionError(f"refusing to replace directory {path}")
        path.unlink()
    path.symlink_to(target)
    return path


def test_refuse_symlinks_lists_paths(jordan: Path, tmp_path: Path) -> None:
    link = _symlink_outside(jordan, "CORE.md", tmp_path)
    with pytest.raises(BundleError, match="CORE.md") as exc:
        refuse_symlinks(jordan)
    assert str(link) in str(exc.value)


def test_compile_refuses_symlinked_index_and_core(jordan: Path, tmp_path: Path) -> None:
    _symlink_outside(jordan, "projects/_index.md", tmp_path)
    with pytest.raises(BundleError, match="symlink"):
        compile_instance(jordan)
    (jordan / "projects" / "_index.md").unlink()
    _symlink_outside(jordan, "CORE.md", tmp_path)
    with pytest.raises(BundleError, match="CORE.md"):
        compile_instance(jordan)
    assert (jordan / "CORE.md").is_symlink()
    outside = (jordan / "CORE.md").resolve()
    assert "Portable Context" not in outside.read_text(encoding="utf-8")


def test_scan_and_mcp_and_import_refuse_pctxignore_symlink(
    jordan: Path, tmp_path: Path
) -> None:
    _symlink_outside(jordan, ".pctxignore", tmp_path)
    with pytest.raises(BundleError, match="symlink"):
        scan_tree(jordan)
    with pytest.raises(BundleError, match="symlink"):
        list_projects(jordan)
    with pytest.raises(BundleError, match="symlink"):
        get_project_context(jordan, "atlas")
    with pytest.raises(BundleError, match="symlink"):
        get_core(jordan)
    src = tmp_path / "fresh"
    src.mkdir()
    (src / "README.md").write_text("# Fresh\n\nImported notes.\n", encoding="utf-8")
    with pytest.raises(BundleError, match="symlink"):
        import_bundle(jordan, src, "fresh-lab", force=True)


def test_render_refuses_any_instance_symlink(jordan: Path, tmp_path: Path) -> None:
    _symlink_outside(jordan, "projects/atlas/knowledge/alias.md", tmp_path)
    with pytest.raises(BundleError, match="symlink"):
        render_bundle_markdown(jordan, ["atlas"])


def test_pull_refuses_symlinked_dest_render_and_agents(
    jordan: Path, tmp_path: Path
) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    render = dest / "render"
    render.symlink_to(tmp_path / "elsewhere")
    (tmp_path / "elsewhere").mkdir()
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["atlas"], dest)
    render.unlink()
    agents = dest / "AGENTS.md"
    agents.symlink_to(tmp_path / "agents-outside.md")
    (tmp_path / "agents-outside.md").write_text("old\n", encoding="utf-8")
    with pytest.raises(BundleError, match="AGENTS.md"):
        pull_projects(jordan, ["atlas"], dest)
    assert agents.is_symlink()
    assert agents.read_text(encoding="utf-8") == "old\n"


def test_is_exportable_allowlist_only_public_ok() -> None:
    from portable_context.bundle import Manifest

    assert is_exportable("public_ok")
    assert is_exportable(" PUBLIC_OK ")
    for value in ("", None, "instance_only", "Instance_Only", "instance-only", "private", "redacted", "garbage"):
        assert not is_exportable(value)
    assert not is_exportable(Manifest(slug="x", privacy="Instance_Only"))
    assert is_exportable(Manifest(slug="x", privacy="public_ok"))


def test_garbage_privacy_refuses_dest_export(jordan: Path, tmp_path: Path) -> None:
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["privacy"] = "private"
    man.write_text(yaml.safe_dump(data), encoding="utf-8")
    dest = tmp_path / "out"
    with pytest.raises(BundleError, match=r"privacy: public_ok"):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert not (dest / "AGENTS.md").exists()


def test_core_drops_non_exportable_denied_ignored_index(
    jordan: Path,
) -> None:
    index = jordan / "projects" / "_index.md"
    _write_project(jordan, "secret-lab", privacy="instance_only", body="SecretLabMarker")
    man = load_manifest(jordan, "secret-lab")
    man.title = "Secret Lab Title"
    from portable_context.bundle import save_manifest

    save_manifest(jordan, man)
    index.write_text(
        index.read_text(encoding="utf-8")
        + "\n- secret-lab must not appear\n"
        + "- see projects/secret-lab\n"
        + "- Secret Lab Title in the index\n"
        + "- unrelated-token stays\n",
        encoding="utf-8",
    )
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "secret-lab must not appear" not in core
    assert "projects/secret-lab" not in core
    assert "Secret Lab Title" not in core
    assert "unrelated-token stays" in core
    assert "SecretLabMarker" not in core

    (jordan / ".pctxignore").write_text("projects/_index.md\n", encoding="utf-8")
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "unrelated-token stays" not in core


def test_import_always_writes_instance_only(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "pub"
    src.mkdir()
    (src / "README.md").write_text(
        "---\ntype: project\nid: project.pub\ntitle: Pub\n"
        "permalink: project-pub\nstatus: active\nprivacy: public_ok\n"
        "---\n\nImported notes.\n",
        encoding="utf-8",
    )
    dest = import_bundle(jordan, src, "pub-lab", force=True)
    man = yaml.safe_load((dest / "manifest.yaml").read_text(encoding="utf-8"))
    assert man["privacy"] == "instance_only"
    ctx = (dest / "context.md").read_text(encoding="utf-8")
    assert "privacy: instance_only" in ctx
    assert "privacy: public_ok" not in ctx


def test_force_import_restores_overwritten_on_failure(jordan: Path, tmp_path: Path) -> None:
    atlas_ctx = jordan / "projects" / "atlas" / "context.md"
    original = atlas_ctx.read_text(encoding="utf-8")
    tree = tmp_path / "tree"
    (tree / "aaa").mkdir(parents=True)
    (tree / "aaa" / "README.md").write_text("# Aaa\n\nFine notes.\n", encoding="utf-8")
    (tree / "atlas").mkdir()
    (tree / "atlas" / "README.md").write_text("# Atlas import\n\nFine notes.\n", encoding="utf-8")
    (tree / "boom").mkdir()
    (tree / "boom" / "README.md").write_text(
        "# Boom\n\n" + "pass" "word: " "hunter2" "CorrectHorse\n",
        encoding="utf-8",
    )
    from portable_context.scan import load_extra_patterns

    plans = plan_imports(tree, extra=load_extra_patterns(jordan), instance_root=jordan)
    assert {p.slug for p in plans} >= {"aaa", "atlas", "boom"}
    with pytest.raises(BundleError, match="privacy scan failed"):
        apply_import_plans(jordan, plans, force=True)
    assert not (jordan / "projects" / "aaa").exists()
    assert atlas_ctx.read_text(encoding="utf-8") == original
    leftovers = list((jordan / "projects").glob(".import-*")) + list(
        (jordan / "projects").glob(".*.import-bak-*")
    )
    assert leftovers == []


def test_duplicate_destination_slugs_rejected(jordan: Path, tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    (tree / "Foo Bar").mkdir(parents=True)
    (tree / "Foo Bar" / "README.md").write_text("# Foo\n\nFine notes.\n", encoding="utf-8")
    (tree / "foo-bar").mkdir()
    (tree / "foo-bar" / "README.md").write_text("# FooBar\n\nFine notes.\n", encoding="utf-8")
    with pytest.raises(BundleError, match="duplicate destination slug"):
        plan_imports(tree, instance_root=jordan)
    result = CliRunner().invoke(
        main, ["import", "--from", str(tree), "--path", str(jordan)]
    )
    assert result.exit_code != 0
    assert "duplicate" in (result.output + (result.stderr or "")).lower()
    assert not (jordan / "projects" / "foo-bar").exists()


def test_http_list_projects_omits_non_exportable(jordan: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    slugs = {row["slug"] for row in list_projects(jordan, http=True)}
    assert "private-lab" not in slugs
    assert "atlas" in slugs
    monkeypatch.setenv("PCTX_MCP_SERVE_INSTANCE_ONLY", "1")
    slugs_on = {row["slug"] for row in list_projects(jordan, http=True)}
    assert "private-lab" in slugs_on


def test_pull_dry_run_validates_like_real_pull(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    harness = CliRunner().invoke(
        main,
        [
            "pull",
            "atlas",
            "--path",
            str(jordan),
            "--dest",
            str(dest),
            "--harness",
            "not-a-harness",
            "--dry-run",
        ],
    )
    assert harness.exit_code != 0
    assert "harness" in (harness.output + (harness.stderr or "")).lower()

    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [onboarding]"
        ),
        encoding="utf-8",
    )
    denied = CliRunner().invoke(
        main,
        ["pull", "onboarding", "--path", str(jordan), "--dest", str(dest), "--dry-run"],
    )
    assert denied.exit_code != 0
    assert "denied" in (denied.output + (denied.stderr or "")).lower()
    assert not (dest / "AGENTS.md").exists()

    unknown = CliRunner().invoke(
        main,
        ["pull", "no-such", "--path", str(jordan), "--dest", str(dest), "--dry-run"],
    )
    assert unknown.exit_code != 0

    (jordan / ".pctxignore").write_text("projects/atlas\n", encoding="utf-8")
    ignored = CliRunner().invoke(
        main,
        ["pull", "atlas", "--path", str(jordan), "--dest", str(dest), "--dry-run"],
    )
    assert ignored.exit_code != 0
    assert "ignored" in (ignored.output + (ignored.stderr or "")).lower()
    (jordan / ".pctxignore").unlink()

    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["privacy"] = "instance_only"
    man.write_text(yaml.safe_dump(data), encoding="utf-8")
    private = CliRunner().invoke(
        main,
        ["pull", "atlas", "--path", str(jordan), "--dest", str(dest), "--dry-run"],
    )
    assert private.exit_code != 0
    assert "public_ok" in (private.output + (private.stderr or ""))

    data["privacy"] = "public_ok"
    man.write_text(yaml.safe_dump(data), encoding="utf-8")
    ok_dest = tmp_path / "ok"
    ok = CliRunner().invoke(
        main,
        ["pull", "atlas", "--path", str(jordan), "--dest", str(ok_dest), "--dry-run"],
    )
    assert ok.exit_code == 0, ok.output
    assert "DRY-RUN would write:" in ok.output
    assert not (ok_dest / "AGENTS.md").exists()


def test_pull_does_not_write_instance_render_copies(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    assert (dest / "render" / "chatgpt-atlas.txt").is_file()
    assert (dest / "render" / "claude-project-atlas.md").is_file()
    assert not (jordan / "render" / "chatgpt-atlas.txt").exists()
    assert not (jordan / "render" / "claude-project-atlas.md").exists()
    assert not (jordan / "render" / "projects" / "atlas.md").exists()
