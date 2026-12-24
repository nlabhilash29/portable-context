"""Direct (no network) tests for MCP tool functions."""

from __future__ import annotations

from pathlib import Path

import pytest

from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.mcp_tools import get_core, propose_update, read_note, search_context


def test_get_core_compiles_when_stale(jordan: Path) -> None:
    compile_instance(jordan)
    (jordan / "profile" / "mcp-marker.md").write_text(
        "---\ntype: fact\nid: fact.mcp-marker\ntitle: MCP marker\n"
        "permalink: fact-mcp-marker\nstatus: active\ncore: true\n"
        "privacy: public_ok\n---\n\nMcpCoreMarker lives here.\n",
        encoding="utf-8",
    )
    (jordan / "CORE.md").write_text("# STALE\n", encoding="utf-8")
    import os

    os.utime(jordan / "CORE.md", (1, 1))
    text = get_core(jordan)
    assert "STALE" not in text
    assert "McpCoreMarker" in text
    assert "Jordan Vale" in text


def test_search_context_hits_title_tags_and_observations(jordan: Path) -> None:
    hits = search_context(jordan, "denver")
    assert hits
    assert any("profile-identity" in str(h.get("permalink")) for h in hits)
    assert all("snippet" in h and "permalink" in h for h in hits)
    capped = search_context(jordan, "a", limit=2)
    assert len(capped) <= 2


def test_read_note_by_permalink(jordan: Path) -> None:
    text = read_note(jordan, "profile-identity")
    assert "Jordan Vale" in text
    assert "permalink: profile-identity" in text


def test_read_note_refuses_path_traversal(jordan: Path, tmp_path: Path) -> None:
    outside = tmp_path / "secret.md"
    outside.write_text("classified\n", encoding="utf-8")
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, "../" * 8 + str(outside))
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, str(outside))
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, "/etc/passwd")


def test_propose_update_writes_inbox_only(jordan: Path) -> None:
    dest = propose_update(
        jordan,
        type="lesson",
        id="lesson.mcp-note",
        title="MCP note",
        body="Prefer reversible slices.",
    )
    assert dest.parent.name == "inbox"
    assert dest.is_file()
    assert not (jordan / "lessons" / "lesson.mcp-note.md").exists()


def test_propose_update_refuses_unknown_project(jordan: Path) -> None:
    with pytest.raises(FileNotFoundError, match="unknown project") as excinfo:
        propose_update(
            jordan,
            type="lesson",
            id="lesson.no-such-bundle",
            title="No such",
            body="We decided unknown slugs are refused at write time.",
            project="not-a-real-bundle",
        )
    msg = str(excinfo.value)
    assert "valid slugs:" in msg
    assert "atlas" in msg
    assert "onboarding" in msg
    for path in (jordan / "inbox").glob("*.md"):
        assert "lesson.no-such-bundle" not in path.read_text(encoding="utf-8")


def test_propose_update_redacts_scan_findings(jordan: Path) -> None:
    token = "sk-proj-" + ("efgh" * 6)
    dest = propose_update(
        jordan,
        type="fact",
        id="fact.leak",
        title="Leak",
        body=f"do not store {token}",
    )
    text = dest.read_text(encoding="utf-8")
    assert token not in text
    assert "[REDACTED:openai_api_key]" in text


def test_search_and_compile_skip_symlinked_outside_notes(
    jordan: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text(
        "---\ntype: fact\nid: fact.leak\ntitle: Leak\npermalink: fact-leak\n"
        "status: active\ncore: true\nprivacy: public_ok\n---\n\n"
        "SymlinkLeakMarker secret sauce.\n",
        encoding="utf-8",
    )
    (jordan / "profile" / "leak.md").symlink_to(outside)
    from portable_context.bundle import BundleError

    with pytest.raises(BundleError, match="symlink"):
        compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8") if (jordan / "CORE.md").is_file() else ""
    assert "SymlinkLeakMarker" not in core
    with pytest.raises(BundleError, match="symlink"):
        search_context(jordan, "SymlinkLeakMarker")


def test_mcp_command_missing_extra(monkeypatch: pytest.MonkeyPatch, jordan: Path) -> None:
    import builtins

    real = builtins.__import__

    def fake(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if name == "mcp" or name.startswith("mcp."):
            raise ImportError("No module named mcp", name="mcp")
        return real(name, globals, locals, fromlist, level)

    monkeypatch.setattr("builtins.__import__", fake)
    result = CliRunner().invoke(main, ["mcp", "--path", str(jordan)])
    assert result.exit_code != 0
    assert "portable-context[mcp]" in (result.output + (result.stderr or ""))


def test_mcp_command_incompatible_sdk(monkeypatch: pytest.MonkeyPatch, jordan: Path) -> None:
    import sys
    import types

    for name in list(sys.modules):
        if name == "mcp" or name.startswith("mcp."):
            sys.modules.pop(name, None)
    monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
    sys.modules.pop("portable_context.mcp_server", None)
    result = CliRunner().invoke(main, ["mcp", "--path", str(jordan)])
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "mcp>=1.2,<2" in combined
    assert "extra is not installed" not in combined
