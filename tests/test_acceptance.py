"""MVP acceptance: scan, compile budgets, install dry-run, inbox, distill."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import CORE_MAX_BYTES_DEFAULT, CORE_MAX_LINES_DEFAULT, compile_instance
from portable_context.concept import parse_concept, split_frontmatter
from portable_context.inbox import apply_proposal
from portable_context.install import install
from portable_context.paths import framework_root
from portable_context.scan import scan_tree


def test_public_scan_is_clean() -> None:
    findings = scan_tree(framework_root(), public=True)
    assert findings == [], "\n".join(f.format() for f in findings)


def test_compile_respects_core_budgets(jordan: Path) -> None:
    written = compile_instance(jordan)
    core = written["CORE.md"]
    text = core.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) <= CORE_MAX_LINES_DEFAULT
    assert len(text.encode("utf-8")) <= CORE_MAX_BYTES_DEFAULT
    assert "Jordan Vale" in text
    assert "Standing rules" in text
    assert "[role]" in text
    rule = jordan / ".rulesync" / "rules" / "00-portable-context.md"
    assert rule.is_file()
    staged = rule.read_text(encoding="utf-8")
    assert "root: true" in staged
    assert "Jordan Vale" in staged
    assert (jordan / ".rulesync" / "skills" / "portable-context" / "SKILL.md").is_file()
    assert (jordan / ".rulesync" / "hooks.jsonc").is_file()


def test_install_dry_run_lists_harness_files(jordan: Path, tmp_path: Path) -> None:
    compile_instance(jordan)
    home = tmp_path / "home"
    home.mkdir()
    paths = install(
        jordan,
        harnesses=["claude-code", "cursor"],
        dry_run=True,
        home=home,
    )
    names = {str(p) for p in paths}
    assert str(home / ".claude" / "CLAUDE.md") in names
    assert str(home / ".claude" / "skills" / "portable-context" / "SKILL.md") in names
    assert str(home / ".claude" / "settings.json") in names
    assert str(home / ".agents" / "skills" / "portable-context" / "SKILL.md") in names
    assert str(home / ".grok" / "AGENTS.md") in names
    assert str(home / ".cursor" / "hooks.json") in names
    assert str(home / ".grok" / "hooks" / "rulesync.json") in names

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "install",
            "--path",
            str(jordan),
            "--harness",
            "claude-code",
            "--dry-run",
            "--home",
            str(home),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "CLAUDE.md" in result.output
    assert "DRY-RUN" in result.output


def test_inbox_apply_fixture(jordan: Path) -> None:
    proposal = jordan / "inbox" / "2026-12-20T1400-cursor.md"
    assert proposal.is_file()
    dest = apply_proposal(jordan, proposal)
    assert dest.is_file()
    concept = parse_concept(dest)
    assert concept is not None
    assert concept.id == "pref.writing.critique-order"
    assert concept.meta.get("permalink") == "pref-writing-critique-order"
    assert "decision" in concept.body.lower()
    assert not proposal.exists()
    applied = list((jordan / "inbox" / "applied").glob("*.md"))
    assert applied


def test_scan_fails_on_injected_pan_and_openai_key(tmp_path: Path) -> None:
    pan = "ABCDE" + "1234" + "F"
    key = "sk-" + ("abcd" * 8)
    dirty = tmp_path / "leak.md"
    dirty.write_text(f"cardholder {pan} and key {key}\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=False)
    rules = {f.rule for f in findings}
    assert "pan" in rules
    assert "openai_api_key" in rules
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "--path", str(tmp_path)])
    assert result.exit_code == 1


def test_distill_missing_key_names_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("PCTX_PROVIDER", raising=False)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "distill",
            "--provider",
            "openai",
            "--path",
            "examples/jordan-vale/transcripts/2026-12-01-prd-review.md",
            "--instance",
            "examples/jordan-vale",
        ],
    )
    assert result.exit_code != 0
    combined = (result.output or "") + (result.stderr or "")
    assert "OPENAI_API_KEY" in combined


def test_distill_mock_openai_compatible_writes_valid_inbox(jordan: Path) -> None:
    items = {
        "items": [
            {
                "type": "preference",
                "id": "pref.writing.one-pager",
                "title": "One-pager PRDs",
                "body": "If the blast radius is one team, write a one-pager.",
                "confidence": "high",
                "privacy_guess": "public_ok",
                "source_span": "I do not want another six-page PRD",
            }
        ]
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            self.rfile.read(length)
            payload = json.dumps(
                {"choices": [{"message": {"content": json.dumps(items)}}]}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A003
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "distill",
                "--provider",
                "openai_compatible",
                "--base-url",
                f"http://{host}:{port}/v1",
                "--path",
                str(jordan / "transcripts" / "2026-12-01-prd-review.md"),
                "--instance",
                str(jordan),
            ],
        )
        assert result.exit_code == 0, result.output
        proposals = list((jordan / "inbox").glob("*-distill.md"))
        assert proposals, result.output
        meta, body = split_frontmatter(proposals[0].read_text(encoding="utf-8"))
        assert meta.get("type") == "preference"
        assert meta.get("id") == "pref.writing.one-pager"
        assert meta.get("permalink") == "pref-writing-one-pager"
        assert "one-pager" in body.lower()
    finally:
        server.shutdown()
        server.server_close()


def test_basic_memory_conventions_on_identity(jordan: Path) -> None:
    path = jordan / "profile" / "identity.md"
    concept = parse_concept(path)
    assert concept is not None
    assert concept.meta.get("title")
    assert concept.meta.get("type") == "fact"
    assert concept.meta.get("permalink") == "profile-identity"
    assert "profile" in (concept.meta.get("tags") or [])
    assert "## Observations" in concept.body
    assert "- [role]" in concept.body
    assert "## Relations" in concept.body
    assert "[[Northline]]" in concept.body
