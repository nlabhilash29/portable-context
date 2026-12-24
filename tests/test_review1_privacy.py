"""Review #1: fail-closed bundle privacy (ignore, symlinks, import, attach, budgets)."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    _fit_bytes,
    filter_index_line,
    import_bundle,
    knowledge_index,
    pull_projects,
    render_bundle_markdown,
    write_dest_render,
)
from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.mcp_tools import get_project_context, list_projects
from portable_context.scan import scan_tree

from tests.test_project_bundles import _write_project


def _password_line() -> str:
    return "pass" "word: " "hunter2" "CorrectHorse"


def _aws_example() -> str:
    return "AKIA" "IOSFODNN7EXAMPLE"


def _blob(root: Path) -> str:
    chunks: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
    return "\n".join(chunks)


def test_bundle_pctxignore_covers_context_md(jordan: Path, tmp_path: Path) -> None:
    canary = "IgnoreContextCanaryXYZ"
    ctx = jordan / "projects" / "atlas" / "context.md"
    ctx.write_text(ctx.read_text(encoding="utf-8") + f"\n\n{canary}\n", encoding="utf-8")
    (jordan / "projects" / "atlas" / ".pctxignore").write_text("context.md\n", encoding="utf-8")

    assert canary not in render_bundle_markdown(jordan, ["atlas"])
    payload = get_project_context(jordan, "atlas")
    assert canary not in payload["context"]
    assert canary not in payload["rendered"]

    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    assert canary not in _blob(dest)


def test_symlink_does_not_leak_denied(jordan: Path, tmp_path: Path) -> None:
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
    knowledge = jordan / "projects" / "atlas" / "knowledge"
    knowledge.mkdir(parents=True, exist_ok=True)
    alias = knowledge / "alias1.md"
    alias.symlink_to(os.path.relpath(onboard, knowledge))
    assert alias.is_symlink()

    with pytest.raises(BundleError, match="symlink"):
        render_bundle_markdown(jordan, ["atlas"])
    dest = tmp_path / "out"
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert canary not in _blob(dest)

    alias.unlink()
    src = tmp_path / "imp"
    (src / "knowledge").mkdir(parents=True)
    (src / "README.md").write_text("# Fine\n\nNo secrets in this import.\n", encoding="utf-8")
    (src / "knowledge" / "alias1.md").symlink_to(onboard)
    imported = import_bundle(jordan, src, "imp-sym", force=True)
    assert not (imported / "knowledge" / "alias1.md").exists()
    assert canary not in _blob(imported)


def test_import_scans_every_suffix(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "hidden-suffix"
    (src / "knowledge").mkdir(parents=True)
    (src / "README.md").write_text("# Hidden\n\nLooks clean.\n", encoding="utf-8")
    (src / "knowledge" / "notes.txt.bak").write_text(_password_line() + "\n", encoding="utf-8")
    (src / "creds.env").write_text(_password_line() + "\n", encoding="utf-8")
    (src / "blob.bin").write_bytes((_aws_example() + "\n").encode("utf-8"))
    with pytest.raises(BundleError, match="privacy scan failed"):
        import_bundle(jordan, src, "hidden-suffix", force=True)
    assert not (jordan / "projects" / "hidden-suffix").exists()

    dry = CliRunner().invoke(
        main,
        ["import", "--from", str(src), "--slug", "hidden-suffix", "--path", str(jordan), "--dry-run"],
    )
    assert dry.exit_code != 0
    combined = dry.output + (dry.stderr or "")
    assert "finding" in combined.lower()
    assert "scan: clean" not in combined


def test_instance_scan_covers_non_suffix_files(jordan: Path) -> None:
    (jordan / "projects" / "atlas" / "creds.env").write_text(_password_line() + "\n", encoding="utf-8")
    (jordan / "projects" / "atlas" / "notes.txt.bak").write_text(_password_line() + "\n", encoding="utf-8")
    findings = scan_tree(jordan)
    paths = {f.path.name for f in findings}
    assert "creds.env" in paths
    assert "notes.txt.bak" in paths


def test_failed_import_keeps_old_bundle_and_scans_decisions(
    jordan: Path, tmp_path: Path
) -> None:
    dest = jordan / "projects" / "keep-me"
    dest.mkdir(parents=True)
    (dest / "context.md").write_text("# Keep\n\nCANARY_ORIGINAL\n", encoding="utf-8")
    (dest / "manifest.yaml").write_text(
        "slug: keep-me\ntitle: Keep\nprivacy: public_ok\nattach: []\n",
        encoding="utf-8",
    )
    src = tmp_path / "leaky"
    src.mkdir()
    (src / "README.md").write_text("# New\n\nClean looking context.\n", encoding="utf-8")
    (src / "decisions").mkdir()
    (src / "decisions" / "choice.md").write_text(_password_line() + "\n", encoding="utf-8")

    dry = CliRunner().invoke(
        main,
        ["import", "--from", str(src), "--slug", "keep-me", "--path", str(jordan), "--dry-run"],
    )
    assert dry.exit_code != 0
    combined = dry.output + (dry.stderr or "")
    assert "finding" in combined.lower()
    assert "decisions" in combined.lower() or "choice.md" in combined

    forced = CliRunner().invoke(
        main,
        [
            "import",
            "--from",
            str(src),
            "--slug",
            "keep-me",
            "--path",
            str(jordan),
            "--force",
        ],
    )
    assert forced.exit_code != 0
    assert "CANARY_ORIGINAL" in (dest / "context.md").read_text(encoding="utf-8")
    assert "hunter2" not in (dest / "context.md").read_text(encoding="utf-8")
    leftovers = list((jordan / "projects").glob(".import-*")) + list(
        (jordan / "projects").glob(".keep-me.bak-*")
    )
    assert leftovers == []

    missing_slug = jordan / "projects" / "leaky-dec"
    CliRunner().invoke(
        main,
        ["import", "--from", str(src), "--slug", "leaky-dec", "--path", str(jordan)],
    )
    assert not missing_slug.exists()


def test_pctxignore_does_not_bypass_public_scan(tmp_path: Path) -> None:
    (tmp_path / ".pctxignore").write_text("profile/identity.md\n", encoding="utf-8")
    identity = tmp_path / "profile" / "identity.md"
    identity.parent.mkdir()
    identity.write_text(_password_line() + "\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=True)
    assert findings
    assert any("identity.md" in f.format() for f in findings)


def test_attach_instance_only_omitted_from_dest(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["attach"] = ["private-lab"]
    man.write_text(yaml.safe_dump(data), encoding="utf-8")

    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    blob = _blob(dest)
    assert "PrivateLabMarker" not in blob
    assert "omitted" in blob.lower()

    local = get_project_context(jordan, "atlas")
    assert "PrivateLabMarker" in local["rendered"]


def test_denied_attach_filtered_from_mcp(jordan: Path) -> None:
    _write_project(jordan, "client-x", privacy="public_ok", body="ClientXMarker")
    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [client-x]"
        ),
        encoding="utf-8",
    )
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["attach"] = ["client-x", "onboarding"]
    man.write_text(yaml.safe_dump(data), encoding="utf-8")

    atlas = next(row for row in list_projects(jordan) if row["slug"] == "atlas")
    assert "client-x" not in atlas["attach"]
    assert "onboarding" in atlas["attach"]
    payload = get_project_context(jordan, "atlas")
    assert "client-x" not in payload["manifest"]["attach"]


def test_index_deny_matches_whole_word_and_path(jordan: Path) -> None:
    index = jordan / "projects" / "_index.md"
    index.write_text(
        index.read_text(encoding="utf-8")
        + "\n- see projects/client-x for the leak\n"
        + "- client-x is a partner\n"
        + "- client-x-extra stays\n",
        encoding="utf-8",
    )
    _write_project(jordan, "client-x", privacy="public_ok", body="ClientXMarker")
    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [client-x]"
        ),
        encoding="utf-8",
    )
    assert filter_index_line("- **client-x** — hidden", {"client-x"}) is False
    assert filter_index_line("- see projects/client-x for the leak", {"client-x"}) is False
    assert filter_index_line("- client-x is a partner", {"client-x"}) is False
    assert filter_index_line("- client-x-extra stays", {"client-x"}) is True
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "projects/client-x" not in core
    assert "client-x is a partner" not in core
    assert "client-x-extra stays" in core


def test_fit_bytes_never_exceeds_budget() -> None:
    assert _fit_bytes("hello world", 4).encode("utf-8") <= b"hell"
    assert len(_fit_bytes("hello world", 4).encode("utf-8")) <= 4
    tiny = _fit_bytes("x" * 400, 10)
    assert len(tiny.encode("utf-8")) <= 10


def test_manifest_budgets_cap_export_and_files(jordan: Path, tmp_path: Path) -> None:
    knowledge = jordan / "projects" / "atlas" / "knowledge"
    knowledge.mkdir(parents=True, exist_ok=True)
    (knowledge / "big.md").write_text("# Big\n\n" + ("word " * 4000), encoding="utf-8")
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["budgets"] = {
        "context_max_bytes": 80,
        "knowledge_max_bytes": 80,
        "export_max_bytes": 200,
        "agents_max_bytes": 180,
    }
    man.write_text(yaml.safe_dump(data), encoding="utf-8")
    rendered = render_bundle_markdown(jordan, ["atlas"])
    assert len(rendered.encode("utf-8")) <= 200
    dest = tmp_path / "out"
    write_dest_render(jordan, ["atlas"], dest, harnesses=["grok", "cursor"])
    files_root = dest / "grok-project" / "atlas" / "files"
    total = 0
    if files_root.is_dir():
        for path in files_root.rglob("*"):
            if path.is_file():
                total += path.stat().st_size
    assert total <= 80
    agents = dest / "AGENTS.md"
    if agents.is_file():
        assert len(agents.read_text(encoding="utf-8").encode("utf-8")) <= 180


def test_dockerfile_nonroot() -> None:
    text = Path("Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^USER ", text, re.M)
    assert "chown" in text
    assert "/data" in text


def test_mcp_serve_removed() -> None:
    result = CliRunner().invoke(main, ["mcp", "serve"])
    combined = (result.output + (result.stderr or "")).lower()
    assert result.exit_code != 0
    assert "unexpected" in combined or "no such command" in combined or "unused" in combined


def test_pctxignore_scanned_on_import(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "ign"
    src.mkdir()
    (src / "README.md").write_text("# Fine\n\nNo body secrets.\n", encoding="utf-8")
    (src / ".pctxignore").write_text(_password_line() + "\n", encoding="utf-8")
    with pytest.raises(BundleError, match="privacy scan failed"):
        import_bundle(jordan, src, "ign-secret", force=True)
    assert not (jordan / "projects" / "ign-secret").exists()
