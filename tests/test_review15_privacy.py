"""Review #15: supersede cannot promote ignored/denied content; import refuses symlink --from."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.bundle import BundleError, pull_projects
from portable_context.cli import main
from portable_context.compile import core_markdown
from portable_context.inbox import apply_proposal, propose


def _blob(root: Path) -> str:
    chunks: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8"))
        except OSError:
            continue
    return "\n".join(chunks)


def _concept_md(*, typ: str, ident: str, title: str, canary: str, core: bool = True) -> str:
    return (
        "---\n"
        f"type: {typ}\nid: {ident}\ntitle: {title}\n"
        f"permalink: {ident.replace('.', '-')}\n"
        "status: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        f"core: {'true' if core else 'false'}\n"
        "---\n\n"
        "## Observations\n\n"
        f"{canary}\n"
    )


def test_ignored_atlas_decision_supersede_as_lesson_is_not_pulled(
    jordan: Path, tmp_path: Path
) -> None:
    canary = "IgnPullCanaryXYZ"
    ign = jordan / "projects" / "atlas" / "decisions" / "ign.md"
    ign.parent.mkdir(parents=True, exist_ok=True)
    ign.write_text(
        _concept_md(typ="decision", ident="decision.ign", title="Ignored", canary=canary),
        encoding="utf-8",
    )
    (jordan / ".pctxignore").write_text("projects/atlas/decisions/ign.md\n", encoding="utf-8")
    before = ign.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.ign-promoted",
            "title": "Promoted",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["decision.ign"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="less restricted"):
        apply_proposal(jordan, proposal)
    assert ign.read_text(encoding="utf-8") == before
    assert not (
        jordan / "projects" / "atlas" / "knowledge" / "lesson.ign-promoted.md"
    ).exists()
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    assert canary not in _blob(dest)


def test_ignored_lesson_supersede_does_not_land_in_core(jordan: Path) -> None:
    canary = "Priv3CoreCanaryXYZ"
    priv = jordan / "lessons" / "priv3.md"
    priv.write_text(
        _concept_md(typ="lesson", ident="lesson.priv3", title="Private", canary=canary),
        encoding="utf-8",
    )
    (jordan / ".pctxignore").write_text("lessons/priv3.md\n", encoding="utf-8")
    before = priv.read_text(encoding="utf-8")
    assert canary not in core_markdown(jordan)
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.priv3-next",
            "title": "Next",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["lesson.priv3"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="less restricted"):
        apply_proposal(jordan, proposal)
    assert priv.read_text(encoding="utf-8") == before
    assert not (jordan / "lessons" / "lesson.priv3-next.md").exists()
    assert canary not in core_markdown(jordan)


def test_denied_bundle_supersede_is_refused(jordan: Path, tmp_path: Path) -> None:
    canary = "DeniedSupersedeCanaryXYZ"
    src = jordan / "projects" / "atlas" / "knowledge" / "denied-note.md"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(
        _concept_md(typ="lesson", ident="lesson.denied-note", title="Denied", canary=canary),
        encoding="utf-8",
    )
    cfg = jordan / "context.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            "deny_projects: []", "deny_projects: [atlas]"
        ),
        encoding="utf-8",
    )
    before = src.read_text(encoding="utf-8")
    proposal = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.denied-next",
            "title": "Next",
            "core": True,
            "privacy": "public_ok",
            "supersedes": ["lesson.denied-note"],
        },
        body=f"## Observations\n\n{canary}\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="denied|hidden|less restricted"):
        apply_proposal(jordan, proposal)
    assert src.read_text(encoding="utf-8") == before
    assert not (
        jordan / "projects" / "atlas" / "knowledge" / "lesson.denied-next.md"
    ).exists()
    assert canary not in core_markdown(jordan)
    dest = tmp_path / "out"
    with pytest.raises(BundleError, match="denied"):
        pull_projects(jordan, ["atlas"], dest)
    if dest.exists():
        assert canary not in _blob(dest)


def test_import_from_symlink_folder_is_refused(jordan: Path, tmp_path: Path) -> None:
    real = tmp_path / "real-src"
    real.mkdir()
    (real / "README.md").write_text("# Fine\n\nImported notes.\n", encoding="utf-8")
    link = tmp_path / "from-link"
    link.symlink_to(real)
    result = CliRunner().invoke(
        main, ["import", "--from", str(link), "--slug", "fromlink", "--path", str(jordan)]
    )
    assert result.exit_code != 0
    blob = (result.output + (result.stderr or "") + str(result.exception or "")).lower()
    assert "symlink" in blob
    assert not (jordan / "projects" / "fromlink").exists()


def test_import_map_symlink_source_is_refused(jordan: Path, tmp_path: Path) -> None:
    real = tmp_path / "mapped"
    real.mkdir()
    (real / "README.md").write_text("# Fine\n\nMapped notes.\n", encoding="utf-8")
    link = tmp_path / "map-link"
    link.symlink_to(real)
    base = tmp_path / "from-real"
    base.mkdir()
    result = CliRunner().invoke(
        main,
        [
            "import",
            "--from",
            str(base),
            "--path",
            str(jordan),
            "--map",
            f"mapped={link}",
        ],
    )
    assert result.exit_code != 0
    blob = (result.output + (result.stderr or "") + str(result.exception or "")).lower()
    assert "symlink" in blob
    assert not (jordan / "projects" / "mapped").exists()
