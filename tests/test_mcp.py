"""Direct (no network) tests for MCP tool functions."""

from __future__ import annotations

from pathlib import Path

import pytest

from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.mcp_tools import (
    INSTANCE_ONLY_HTTP_ENV,
    get_core,
    list_projects,
    propose_update,
    read_note,
    search_context,
)
from tests.test_project_bundles import _write_project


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


def _unknown_listing(root: Path, slug: str, *, http: bool) -> str:
    visible = [row["slug"] for row in list_projects(root, http=http)]
    listing = ", ".join(visible) if visible else "(none)"
    return f"unknown project {slug!r}; valid slugs: {listing}"


def _inbox_mentions(jordan: Path, needle: str) -> bool:
    return any(needle in p.read_text(encoding="utf-8") for p in (jordan / "inbox").glob("*.md"))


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
    assert msg == _unknown_listing(jordan, "not-a-real-bundle", http=False)
    assert "valid slugs:" in msg
    assert "atlas" in msg
    assert "onboarding" in msg
    assert not _inbox_mentions(jordan, "lesson.no-such-bundle")


def test_propose_update_http_unknown_list_matches_list_projects(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    local_slugs = [row["slug"] for row in list_projects(jordan, http=False)]
    http_slugs = [row["slug"] for row in list_projects(jordan, http=True)]
    assert "private-lab" in local_slugs
    assert "private-lab" not in http_slugs
    with pytest.raises(FileNotFoundError) as excinfo:
        propose_update(
            jordan,
            type="lesson",
            id="lesson.http-unknown-list",
            title="No such",
            body="We decided the HTTP unknown-slug list matches list_projects.",
            project="not-a-real-bundle",
            http=True,
        )
    msg = str(excinfo.value)
    assert msg == _unknown_listing(jordan, "not-a-real-bundle", http=True)
    assert "private-lab" not in msg
    assert "atlas" in msg
    assert not _inbox_mentions(jordan, "lesson.http-unknown-list")


def test_propose_update_http_refuses_instance_only_as_unknown(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    with pytest.raises(FileNotFoundError) as hidden:
        propose_update(
            jordan,
            type="lesson",
            id="lesson.http-hidden-lab",
            title="Hidden",
            body="We decided HTTP MCP must not confirm instance_only slugs.",
            project="private-lab",
            http=True,
        )
    with pytest.raises(FileNotFoundError) as missing:
        propose_update(
            jordan,
            type="lesson",
            id="lesson.http-missing-lab",
            title="Missing",
            body="We decided a missing slug uses the same unknown-project error.",
            project="not-a-real-bundle",
            http=True,
        )
    hidden_msg = str(hidden.value)
    missing_msg = str(missing.value)
    assert hidden_msg.split(";", 1)[1] == missing_msg.split(";", 1)[1]
    assert hidden_msg == _unknown_listing(jordan, "private-lab", http=True)
    assert "instance_only" not in hidden_msg
    assert "denied" not in hidden_msg.lower()
    assert not _inbox_mentions(jordan, "lesson.http-hidden-lab")


def test_propose_update_http_env_allows_instance_only(
    jordan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INSTANCE_ONLY_HTTP_ENV, "1")
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = propose_update(
        jordan,
        type="lesson",
        id="lesson.http-env-lab",
        title="Allowed",
        body="We decided HTTP MCP can serve instance_only when the env is set.",
        project="private-lab",
        http=True,
    )
    assert dest.is_file()
    assert "project: private-lab" in dest.read_text(encoding="utf-8")


def test_propose_update_local_allows_instance_only(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = propose_update(
        jordan,
        type="lesson",
        id="lesson.local-lab",
        title="Local lab",
        body="We decided local stdio MCP still allows instance_only slugs.",
        project="private-lab",
        http=False,
    )
    assert dest.is_file()
    assert "project: private-lab" in dest.read_text(encoding="utf-8")


def test_propose_update_always_refuses_denied_as_unknown(jordan: Path) -> None:
    cfg = jordan / "context.yaml"
    text = cfg.read_text(encoding="utf-8")
    cfg.write_text(text.replace("deny_projects: []", "deny_projects: [hidden-x]"), encoding="utf-8")
    _write_project(jordan, "hidden-x", privacy="public_ok", body="HiddenXMarker")
    for http_flag, ident in ((False, "lesson.denied-local"), (True, "lesson.denied-http")):
        with pytest.raises(FileNotFoundError) as hidden:
            propose_update(
                jordan,
                type="lesson",
                id=ident,
                title="Denied",
                body="We decided denied slugs use the generic unknown-project error.",
                project="hidden-x",
                http=http_flag,
            )
        with pytest.raises(FileNotFoundError) as missing:
            propose_update(
                jordan,
                type="lesson",
                id=f"{ident}-missing",
                title="Missing",
                body="We decided a missing slug matches the denied-slug error listing.",
                project="not-a-real-bundle",
                http=http_flag,
            )
        hidden_msg = str(hidden.value)
        assert hidden_msg.split(";", 1)[1] == str(missing.value).split(";", 1)[1]
        assert hidden_msg == _unknown_listing(jordan, "hidden-x", http=http_flag)
        assert "denied" not in hidden_msg.lower()
        assert "hidden-x" not in hidden_msg.split(";", 1)[1]
        assert not _inbox_mentions(jordan, ident)


def test_propose_update_always_refuses_pctxignore_as_unknown(jordan: Path) -> None:
    _write_project(jordan, "ghost", privacy="public_ok", body="GhostMarker")
    (jordan / ".pctxignore").write_text("projects/ghost\n", encoding="utf-8")
    for http_flag, ident in ((False, "lesson.ghost-local"), (True, "lesson.ghost-http")):
        with pytest.raises(FileNotFoundError) as hidden:
            propose_update(
                jordan,
                type="lesson",
                id=ident,
                title="Ghost",
                body="We decided .pctxignore-hidden slugs use the generic unknown-project error.",
                project="ghost",
                http=http_flag,
            )
        with pytest.raises(FileNotFoundError) as missing:
            propose_update(
                jordan,
                type="lesson",
                id=f"{ident}-missing",
                title="Missing",
                body="We decided a missing slug matches the ignored-slug error listing.",
                project="not-a-real-bundle",
                http=http_flag,
            )
        hidden_msg = str(hidden.value)
        assert hidden_msg.split(";", 1)[1] == str(missing.value).split(";", 1)[1]
        assert hidden_msg == _unknown_listing(jordan, "ghost", http=http_flag)
        listing = hidden_msg.split(";", 1)[1]
        assert "ghost" not in listing
        assert not _inbox_mentions(jordan, ident)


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
