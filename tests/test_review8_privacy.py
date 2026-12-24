"""Review #8: strict slug grammar; comma/uppercase/space folders never export."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    Manifest,
    import_bundle,
    is_valid_folder_slug,
    link_projects,
    list_project_slugs,
    parse_import_map,
    pull_projects,
    save_manifest,
    slugify_folder,
)
from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.mcp_tools import list_projects
from portable_context.scan import scan_tree


def _bundle(root: Path, name: str, *, canary: str) -> Path:
    folder = root / "projects" / name
    folder.mkdir(parents=True)
    (folder / "context.md").write_text(
        "---\n"
        f"type: project\nid: project.bad\ntitle: {name}\n"
        "permalink: project-bad\nstatus: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\ncore: true\n"
        "---\n\n"
        f"{canary}\n",
        encoding="utf-8",
    )
    return folder


def test_comma_slug_folder_is_skipped_never_exported(
    jordan: Path, tmp_path: Path
) -> None:
    folder = _bundle(jordan, "a, b", canary="CommaSlugCanaryXYZ")
    assert not is_valid_folder_slug(folder.name)
    assert "a, b" not in list_project_slugs(jordan)
    assert "a, b" not in {row["slug"] for row in list_projects(jordan)}
    with pytest.raises(BundleError, match="invalid project slug"):
        pull_projects(jordan, ["a, b"], tmp_path / "out")
    with pytest.raises(BundleError, match="invalid project slug"):
        link_projects(jordan, "a, b", "atlas")
    with pytest.raises(BundleError, match="invalid project slug"):
        save_manifest(jordan, Manifest(slug="a, b", title="X", privacy="public_ok"))
    with pytest.raises(BundleError, match="invalid project slug"):
        parse_import_map(["a, b=/tmp/x"], tmp_path)
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "CommaSlugCanaryXYZ" not in core
    findings = scan_tree(jordan)
    assert any(f.rule == "invalid_slug" and "a, b" in f.message for f in findings)
    compiled = CliRunner().invoke(main, ["compile", "--path", str(jordan)])
    blob = (compiled.output + (compiled.stderr or "")).lower()
    assert compiled.exit_code == 0, compiled.output
    assert "warning" in blob
    assert "a, b" in (compiled.output + (compiled.stderr or ""))


def test_uppercase_or_spaces_slug_folder_is_skipped(jordan: Path, tmp_path: Path) -> None:
    folder = _bundle(jordan, "Atlas Lab", canary="SpaceSlugCanaryXYZ")
    assert not is_valid_folder_slug("Atlas Lab")
    assert not is_valid_folder_slug("Atlas")
    assert "Atlas Lab" not in list_project_slugs(jordan)
    with pytest.raises(BundleError, match="invalid project slug"):
        pull_projects(jordan, ["Atlas Lab"], tmp_path / "out")
    with pytest.raises(BundleError, match="invalid project slug"):
        parse_import_map(["Atlas Lab=/tmp/x"], tmp_path)
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "SpaceSlugCanaryXYZ" not in core
    findings = scan_tree(jordan)
    assert any(f.rule == "invalid_slug" and "Atlas Lab" in f.message for f in findings)
    assert slugify_folder("a, b") == "a-b"
    assert slugify_folder("Atlas Lab") == "atlas-lab"
    src = tmp_path / "Atlas Lab"
    src.mkdir()
    (src / "README.md").write_text("# Fine\n\nImported notes.\n", encoding="utf-8")
    dest = import_bundle(jordan, src, "Atlas Lab")
    assert dest.name == "atlas-lab"
    assert "atlas-lab" in list_project_slugs(jordan)
