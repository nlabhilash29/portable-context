"""One-time Claude / ChatGPT export.zip import. Synthetic fixtures only."""

from __future__ import annotations

import json
import stat
import zipfile
from pathlib import Path

from click.testing import CliRunner

from portable_context.bundle import load_manifest
from portable_context.cli import main
import pytest

from portable_context.exportzip import (
    KIND_CHATGPT,
    KIND_CLAUDE,
    SPLIT_EXPORT_MSG,
    ExportError,
    extract_zip,
    import_export_zip,
)


def _password_line() -> str:
    return "pass" "word: " "hunter2" "CorrectHorse"


def _zip(path: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return path


def chatgpt_export_json(*, dirty: bool = False) -> str:
    mapping = {
        "n1": {
            "parent": None,
            "message": {
                "author": {"role": "user"},
                "content": {"parts": ["We decided the synthetic ChatGPT atlas group is private."]},
            },
        },
        "n2": {
            "parent": "n1",
            "message": {
                "author": {"role": "assistant"},
                "content": {"parts": ["Noted. Funnel stays YAML."]},
            },
        },
    }
    convs = [
        {
            "title": "Synthetic ChatGPT Atlas",
            "id": "conv-synthetic-chatgpt-atlas",
            "current_node": "n2",
            "mapping": mapping,
        }
    ]
    if dirty:
        convs.append(
            {
                "title": "Synthetic leak",
                "id": "conv-synthetic-leak",
                "current_node": "x2",
                "mapping": {
                    "x1": {
                        "parent": None,
                        "message": {
                            "author": {"role": "user"},
                            "content": {"parts": ["store " + _password_line()]},
                        },
                    },
                    "x2": {
                        "parent": "x1",
                        "message": {
                            "author": {"role": "assistant"},
                            "content": {"parts": ["I will not store that."]},
                        },
                    },
                },
            }
        )
    return json.dumps(convs)


def claude_export_files() -> dict[str, str]:
    convs = [
        {
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0001",
            "name": "Design review",
            "project_uuid": "proj-synthetic-claude",
            "chat_messages": [
                {"sender": "human", "text": "We decided warehouse freshness stays a blocker."},
                {"sender": "assistant", "text": "Will keep it in the synthetic Claude bundle."},
            ],
        },
        {
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0002",
            "name": "Loose chat",
            "chat_messages": [
                {"sender": "human", "text": "Remember this ungrouped Claude conversation."},
            ],
        },
    ]
    projects = [{"uuid": "proj-synthetic-claude", "name": "Synthetic Claude Atlas"}]
    return {
        "conversations.json": json.dumps(convs),
        "projects.json": json.dumps(projects),
    }


def test_chatgpt_export_maps_instance_only(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(tmp_path / "chatgpt.zip", {"conversations.json": chatgpt_export_json()})
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    plan = import_export_zip(jordan, zpath, dry_run=False)
    assert plan.kind == KIND_CHATGPT
    assert plan.written
    after = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    created = after - before
    assert created
    for slug in created:
        manifest = load_manifest(jordan, slug)
        assert manifest.privacy == "instance_only"
        assert manifest.source.get("kind") == KIND_CHATGPT


def test_claude_export_maps_instance_only(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(tmp_path / "claude.zip", claude_export_files())
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    plan = import_export_zip(jordan, zpath, dry_run=False)
    assert plan.kind == KIND_CLAUDE
    after = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    created = after - before
    assert "synthetic-claude-atlas" in created or any("claude" in s for s in created)
    for slug in created:
        assert load_manifest(jordan, slug).privacy == "instance_only"


def test_dry_run_writes_nothing(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(tmp_path / "chatgpt.zip", {"conversations.json": chatgpt_export_json()})
    snapshot = {
        p.relative_to(jordan): p.read_bytes() if p.is_file() else None
        for p in jordan.rglob("*")
        if ".git" not in p.parts
    }
    runner = CliRunner()
    result = runner.invoke(
        main, ["import", "--from", str(zpath), "--path", str(jordan), "--dry-run"]
    )
    assert result.exit_code == 0, result.output
    assert "dry-run" in result.output
    assert "instance_only" in result.output
    after = {
        p.relative_to(jordan): p.read_bytes() if p.is_file() else None
        for p in jordan.rglob("*")
        if ".git" not in p.parts
    }
    assert after == snapshot


def test_scan_findings_skip_listed(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(
        tmp_path / "mixed.zip", {"conversations.json": chatgpt_export_json(dirty=True)}
    )
    runner = CliRunner()
    result = runner.invoke(main, ["import", "--from", str(zpath), "--path", str(jordan)])
    assert result.exit_code != 0
    assert "scan" in result.output.lower() or "finding" in result.output.lower()
    slugs = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    assert "synthetic-leak" not in slugs


def test_split_claude_export_nested_zips_refused(jordan: Path, tmp_path: Path) -> None:
    inner = tmp_path / "conversations-000.zip"
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("placeholder.txt", "not parsed\n")
    outer = tmp_path / "claude-split.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.write(inner, arcname="conversations-000.zip")
        zf.writestr("manifest.json", json.dumps({"files": ["conversations-000.zip"]}))
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    with pytest.raises(ExportError, match="split data export"):
        import_export_zip(jordan, outer)
    after = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    assert after == before
    runner = CliRunner()
    result = runner.invoke(main, ["import", "--from", str(outer), "--path", str(jordan)])
    assert result.exit_code != 0
    assert "split" in result.output.lower()
    assert "conversations.json" in result.output or "Nested-zip" in result.output or "nested" in result.output.lower()


def test_split_claude_export_manifest_without_conversations(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(
        tmp_path / "manifest-only.zip",
        {"manifest.json": json.dumps({"account": "synthetic", "files": ["conversations-000.zip"]})},
    )
    with pytest.raises(ExportError, match="split data export") as excinfo:
        import_export_zip(jordan, zpath)
    assert "not supported" in str(excinfo.value)
    assert "conversations.json" in str(excinfo.value)


def test_import_idempotent(jordan: Path, tmp_path: Path) -> None:
    zpath = _zip(tmp_path / "chatgpt.zip", {"conversations.json": chatgpt_export_json()})
    first = import_export_zip(jordan, zpath)
    n = len(first.written)
    assert n >= 1
    second = import_export_zip(jordan, zpath)
    assert second.written == []
    assert second.skipped_existing


def _symlink_dir_zip(path: Path, extra: dict[str, str] | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("linkdir/")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o755) << 16
        zf.writestr(info, b"/tmp/outside")
        for name, body in (extra or {}).items():
            zf.writestr(name, body)
    return path


def test_symlink_directory_entry_refused_cleanly(jordan: Path, tmp_path: Path) -> None:
    zpath = _symlink_dir_zip(
        tmp_path / "sym.zip",
        {"conversations.json": chatgpt_export_json()},
    )
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    dest = tmp_path / "extracted"
    dest.mkdir()
    with pytest.raises(ExportError, match="symbolic link") as excinfo:
        extract_zip(zpath, dest)
    assert "linkdir" in str(excinfo.value)
    assert "NotADirectoryError" not in str(excinfo.value)
    leftover = [p for p in dest.rglob("*") if p.exists()] if dest.exists() else []
    assert leftover == []
    with pytest.raises(ExportError, match="symbolic link"):
        import_export_zip(jordan, zpath)
    after = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    assert after == before
    runner = CliRunner()
    result = runner.invoke(main, ["import", "--from", str(zpath), "--path", str(jordan)])
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "symbolic link" in combined.lower() or "symlink" in combined.lower()
    assert "NotADirectoryError" not in combined
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before


def _lying_size_zip(path: Path, files: dict[str, str]) -> Path:
    """Valid zip, then falsify CRC + uncompressed size so extract hits Bad CRC-32."""
    _zip(path, files)
    raw = bytearray(path.read_bytes())
    local = raw.find(b"PK\x03\x04")
    assert local >= 0
    raw[local + 14] ^= 0xFF
    raw[local + 22 : local + 26] = (1).to_bytes(4, "little")
    central = raw.find(b"PK\x01\x02")
    assert central >= 0
    raw[central + 16] ^= 0xFF
    raw[central + 24 : central + 28] = (1).to_bytes(4, "little")
    path.write_bytes(raw)
    return path


def test_lying_member_size_is_clean_export_error(jordan: Path, tmp_path: Path) -> None:
    zpath = _lying_size_zip(
        tmp_path / "lying.zip", {"conversations.json": chatgpt_export_json()}
    )
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    dest = tmp_path / "extracted-lying"
    dest.mkdir()
    with pytest.raises(ExportError, match="corrupt|truncated|CRC") as excinfo:
        extract_zip(zpath, dest)
    assert "BadZipFile" not in type(excinfo.value).__name__
    leftover = list(dest.iterdir()) if dest.exists() else []
    assert leftover == []
    with pytest.raises(ExportError):
        import_export_zip(jordan, zpath)
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before
    runner = CliRunner()
    result = runner.invoke(main, ["import", "--from", str(zpath), "--path", str(jordan)])
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "Traceback" not in combined
    assert "Error:" in combined or "corrupt" in combined.lower() or "truncat" in combined.lower()
    assert "BadZipFile" not in combined
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before


def test_uncompressed_size_cap_declared_and_cli(jordan: Path, tmp_path: Path) -> None:
    body = chatgpt_export_json()
    assert len(body.encode("utf-8")) > 64
    zpath = _zip(tmp_path / "big.zip", {"conversations.json": body})
    before = {p.name for p in (jordan / "projects").iterdir() if p.is_dir()}
    dest = tmp_path / "extracted-cap"
    dest.mkdir()
    with pytest.raises(ExportError, match="exceeds"):
        extract_zip(zpath, dest, max_size=64)
    leftover = list(dest.iterdir()) if dest.exists() else []
    assert leftover == []
    with pytest.raises(ExportError, match="exceeds"):
        import_export_zip(jordan, zpath, max_size=64)
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before
    with pytest.raises(ExportError, match="per-member"):
        import_export_zip(jordan, zpath, max_size=10**12, max_member_size=64)
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["import", "--from", str(zpath), "--path", str(jordan), "--max-size", "64"],
    )
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "exceeds" in combined.lower() or "cap" in combined.lower()
    assert {p.name for p in (jordan / "projects").iterdir() if p.is_dir()} == before
    # Default caps still accept a tiny synthetic export.
    plan = import_export_zip(jordan, zpath)
    assert plan.written
