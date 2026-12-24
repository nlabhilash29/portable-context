"""Review #7: scanner tightening, write-path defaults, git install, simplifications."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.concept import split_frontmatter
from portable_context.inbox import apply_proposal, propose
from portable_context.initcmd import init_instance
from portable_context.install_spec import pip_git_spec
from portable_context.mcp_tools import propose_update, read_note
from portable_context.providers import resolve_provider
from portable_context.pull import clone_or_fetch
from portable_context.scan import (
    LINE_SCAN_LIMIT,
    LINE_WINDOW,
    findings_from_text,
    load_extra_patterns,
    redact,
)


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def test_email_skip_only_git_local_or_path_colon() -> None:
    dummy = Path("<mem>")
    assert "email" in _rules("Contact jane@" + "corp.io: handles billing")
    assert "email" in _rules("- jane@" + "corp.io:")
    for line in (
        "git@gitlab.com:group/repo.git",
        "deploy@192.168.1.1:opt/app",
        "user@host:~/.ssh/config",
    ):
        assert findings_from_text(dummy, line) == [], line
        assert redact(line) == line


def test_markdown_password_and_otp_emphasis() -> None:
    val = "hunter2"
    code = "482913"
    cases = [
        "**" + "Password" + ":** " + val,
        "**" + "password" + "**: " + val,
        "`" + "password" + "`: " + val,
        "**" + "OTP" + ":** " + code,
        "OTP is **" + code + "**",
    ]
    for line in cases:
        rules = _rules(line)
        assert rules & {"password_assignment", "otp_phrase"}, line
        redacted = redact(line)
        assert val not in redacted
        assert code not in redacted


def test_unterminated_quote_backslashes_finish_quickly() -> None:
    text = "pass" + "word: \"" + ("\\" * 60)
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), text)
    assert time.perf_counter() - t0 < 0.5


def test_dotted_values_flag_unless_known_root_or_call() -> None:
    must = [
        "pass" + "word = correct.horse",
        "pass" + 'word = "correct.horse"',
        "DB_" + "PASSWORD" + "=hunter2.x",
        "secret" + ": my.secret.value",
        "api_" + "key = abc.def",
    ]
    for line in must:
        assert "password_assignment" in _rules(line), line
        assert redact(line) != line
    skip = [
        "pass" + "word: os.environ['X']",
        "pass" + "word: os.getenv('X')",
        "api_" + "key: process.env.X",
        "pass" + "word: req.body.password",
        "pass" + "word: config.password",
        "pass" + "word: settings.SECRET",
        "pass" + "word: self.token",
        "secret" + ": foo.bar()",
        "secret" + ": foo.bar[0]",
    ]
    dummy = Path("<mem>")
    for line in skip:
        assert findings_from_text(dummy, line) == [], line


def test_otp_fillers_code_sent_received() -> None:
    for line in (
        "OTP" + " code " + "123456",
        "OTP" + " code: " + "482913",
        "OTP" + " sent: " + "482913",
        "OTP" + " received: " + "482913",
    ):
        assert "otp_phrase" in _rules(line), line
        assert redact(line) != line


def test_empty_value_next_line_flags_and_nested_yaml_stays_clean() -> None:
    val = "hunter2"
    extra = "abc123"
    cases = [
        "pass" + "word:\n  " + val,
        "api_" + "key:\n    " + extra,
        "db_" + "password" + " =" + "\n" + val,
    ]
    for blob in cases:
        assert "password_assignment" in _rules(blob), blob
        redacted = redact(blob)
        assert val not in redacted
        assert extra not in redacted
    nested = "pass" + "word:\n  type: string"
    assert "password_assignment" in _rules(nested)
    assert "string" not in redact(nested)


def test_pathological_lines_and_window_boundary_under_limits() -> None:
    val = "hunter2"
    payloads = [
        ("abc.def.ghi-jkl " * 12000)[:200_000],
        ("foo-bar-baz-quux " * 12000)[:200_000],
        ("555-0100 " * 25000)[:200_000],
        (("pass" + "word:   ") * 16000)[:200_000],
    ]
    for blob in payloads:
        t0 = time.perf_counter()
        findings_from_text(Path("<mem>"), blob)
        assert time.perf_counter() - t0 < 2.0
    filler = "n" * (LINE_WINDOW - 20)
    tail = "n" * (LINE_SCAN_LIMIT + 100)
    line = filler + " pass" + "word: " + val + " " + tail
    assert len(line) > LINE_SCAN_LIMIT
    text = "alpha\nbeta\n" + line
    hits = [f for f in findings_from_text(Path("<mem>"), text) if f.rule == "password_assignment"]
    assert hits
    assert all(f.line == 3 for f in hits)
    assert val not in redact(text)


def test_unquoted_value_keeps_trailing_brace_and_title_roundtrip(jordan: Path) -> None:
    blob = "pass" + "word: hunter2}"
    out = redact(blob)
    assert "hunter2" not in out
    assert out.endswith("}")
    proposal = propose(
        jordan,
        meta={"type": "fact", "id": "fact.round-title", "title": "pass" + "word: hunter2"},
        body="safe body",
        action="add",
    )
    raw = proposal.read_text(encoding="utf-8")
    assert "hunter2" not in raw
    meta, body = split_frontmatter(raw)
    assert meta["title"]
    assert "safe body" in body
    dest = apply_proposal(jordan, proposal)
    applied_meta, applied_body = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert "hunter2" not in applied_meta["title"]
    assert "safe body" in applied_body


def test_distill_json_with_trailing_assignment_still_parses(
    jordan: Path, tmp_path: Path
) -> None:
    transcript = tmp_path / "session.md"
    transcript.write_text("talk about keys\n", encoding="utf-8")
    items = {
        "items": [
            {
                "type": "lesson",
                "id": "lesson.parse-json",
                "title": "Parsed",
                "body": "tail " + "password" + "=abc123",
                "confidence": "low",
                "privacy_guess": "instance_only",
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
        result = CliRunner().invoke(
            main,
            [
                "distill",
                "--provider",
                "openai_compatible",
                "--base-url",
                f"http://{host}:{port}/v1",
                "--path",
                str(transcript),
                "--instance",
                str(jordan),
            ],
        )
        assert result.exit_code == 0, result.output
        proposals = list((jordan / "inbox").glob("*-distill.md"))
        assert proposals
        text = proposals[0].read_text(encoding="utf-8")
        assert "abc123" not in text
        split_frontmatter(text)
    finally:
        server.shutdown()
        server.server_close()


def test_invalid_extra_pattern_and_unreadable_context_are_hard_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inst = tmp_path / "inst"
    inst.mkdir()
    (inst / "context.yaml").write_text(
        "privacy:\n  deny_patterns_extra: ['[']\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="valid regex"):
        load_extra_patterns(inst)

    def boom(*_a: object, **_k: object) -> bytes:
        raise OSError("permission denied")

    monkeypatch.setattr(Path, "read_bytes", boom)
    with pytest.raises(ValueError, match="cannot read"):
        load_extra_patterns(inst)


def test_cli_update_empty_body_keeps_existing(jordan: Path) -> None:
    dest = jordan / "profile" / "fact.keep-body.md"
    dest.write_text(
        "---\n"
        "type: fact\nid: fact.keep-body\ntitle: Original\n"
        "permalink: fact-keep-body\nstatus: active\n"
        "created_at: 2025-01-01\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nKeep this body.\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "fact",
            "--id",
            "fact.keep-body",
            "--title",
            "CLI title",
            "--action",
            "update",
            "--body",
            "",
        ],
    )
    assert result.exit_code == 0, result.output
    proposal = Path(result.output.strip().splitlines()[-1])
    _meta, body = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert "Keep this body" not in body
    applied = apply_proposal(jordan, proposal)
    _am, ab = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert "Keep this body" in ab
    assert _am["title"] == "CLI title"


def _seed_existing(jordan: Path, ident: str = "fact.keep-defaults") -> Path:
    dest = jordan / "profile" / f"{ident}.md"
    dest.write_text(
        "---\n"
        f"type: fact\nid: {ident}\ntitle: Original\n"
        f"permalink: {ident.replace('.', '-')}\nstatus: active\n"
        "created_at: 2025-01-01\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nOriginal body.\n",
        encoding="utf-8",
    )
    return dest


def test_existing_id_preserves_defaults_via_cli_mcp_distill(
    jordan: Path, tmp_path: Path
) -> None:
    ident = "fact.keep-defaults"
    _seed_existing(jordan, ident)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "fact",
            "--id",
            ident,
            "--title",
            "CLI add",
            "--action",
            "update",
            "--body",
            "CLI add body",
        ],
    )
    assert result.exit_code == 0, result.output
    cli_path = Path(result.output.strip().splitlines()[-1])
    cli_meta, _ = split_frontmatter(cli_path.read_text(encoding="utf-8"))
    for key in ("created_at", "generated", "verified", "privacy", "status"):
        assert key not in cli_meta, key
    applied = apply_proposal(jordan, cli_path)
    meta, _ = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert meta["created_at"] == "2025-01-01"
    assert meta["verified"] is True
    assert meta["privacy"] == "public_ok"

    mcp = propose_update(jordan, type="fact", id=ident, title="MCP title", body="MCP body")
    mcp_meta, _ = split_frontmatter(mcp.read_text(encoding="utf-8"))
    for key in ("created_at", "generated", "verified", "privacy", "status"):
        assert key not in mcp_meta, key
    applied = apply_proposal(jordan, mcp)
    meta, _ = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert meta["created_at"] == "2025-01-01"
    assert meta["verified"] is True
    assert meta["privacy"] == "public_ok"

    transcript = tmp_path / "t.md"
    transcript.write_text("session notes\n", encoding="utf-8")
    items = {
        "items": [
            {
                "type": "fact",
                "id": ident,
                "title": "Distill title",
                "body": "Distill body",
                "confidence": "low",
                "privacy_guess": "instance_only",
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
        result = CliRunner().invoke(
            main,
            [
                "distill",
                "--provider",
                "openai_compatible",
                "--base-url",
                f"http://{host}:{port}/v1",
                "--path",
                str(transcript),
                "--instance",
                str(jordan),
            ],
        )
        assert result.exit_code == 0, result.output
    finally:
        server.shutdown()
        server.server_close()
    distill_files = list((jordan / "inbox").glob("*-distill.md"))
    assert distill_files
    dmeta, _ = split_frontmatter(distill_files[0].read_text(encoding="utf-8"))
    for key in ("created_at", "generated", "verified", "privacy", "status"):
        assert key not in dmeta, key
    applied = apply_proposal(jordan, distill_files[0])
    meta, _ = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert meta["created_at"] == "2025-01-01"
    assert meta["verified"] is True
    assert meta["privacy"] == "public_ok"


def test_distill_redacts_transcript_filename(jordan: Path, tmp_path: Path) -> None:
    email = "ada@" + "file.invalid"
    transcript = tmp_path / f"leak-{email}.txt"
    transcript.write_text("plain notes\n", encoding="utf-8")
    captured: dict[str, str] = {}
    items = {
        "items": [
            {
                "type": "lesson",
                "id": "lesson.file-name",
                "title": "Named",
                "body": "ok",
                "confidence": "low",
            }
        ]
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            captured["body"] = self.rfile.read(length).decode("utf-8")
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
        result = CliRunner().invoke(
            main,
            [
                "distill",
                "--provider",
                "openai_compatible",
                "--base-url",
                f"http://{host}:{port}/v1",
                "--path",
                str(transcript),
                "--instance",
                str(jordan),
            ],
        )
        assert result.exit_code == 0, result.output
        assert email not in captured["body"]
        assert "REDACTED" in captured["body"]
    finally:
        server.shutdown()
        server.server_close()


def test_pull_scopes_header_and_skips_non_github(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[list[str]] = []

    class R:
        stdout = ""
        stderr = ""
        returncode = 0

    def fake_run(cmd: list[str], **kwargs: object) -> R:
        captured.append(list(cmd))
        return R()

    monkeypatch.setattr("portable_context.pull._run", fake_run)
    monkeypatch.setattr("portable_context.pull.shutil.which", lambda *_a, **_k: None)
    monkeypatch.setenv("PCTX_GITHUB_TOKEN", "tok_secret_value")
    clone_or_fetch("https://gitlab.com/owner/repo.git", tmp_path / "gl")
    joined = [" ".join(c) for c in captured]
    assert not any("extraHeader" in row for row in joined)

    captured.clear()
    clone_or_fetch("owner/repo", tmp_path / "gh")
    joined = [" ".join(c) for c in captured]
    assert any("http.https://github.com/.extraHeader=" in row for row in joined)


def test_init_substitutes_git_ref_and_prints_gh(tmp_path: Path) -> None:
    dest = init_instance(dest=tmp_path / "inst")
    wf = (dest / ".github" / "workflows" / "privacy.yml").read_text(encoding="utf-8")
    assert "@v0.1.0" in wf
    assert "@<ref>" not in wf
    assert "nlabhilash29/portable-context" in wf
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["init", "--path", str(tmp_path / "inst2"), "--repo", "owner/ctx"],
    )
    assert result.exit_code == 0, result.output
    assert "gh repo create owner/ctx --private --source" in result.output
    assert "--create-remote" not in result.output


def test_skill_and_install_docs_match_actual_paths() -> None:
    skill = Path("skills/portable-context/SKILL.md").read_text(encoding="utf-8")
    assert "~/.claude/" + "portable-context" not in skill
    assert "~/.agents/" + "portable-context" not in skill
    assert "~/.claude/CLAUDE.md" in skill
    assert "https://github.com/nlabhilash29/portable-context/blob/main/docs/privacy.md" in skill
    assert "mvp/framework-v1" not in skill
    assert "../../docs/privacy.md" not in skill
    assert (Path("docs") / "privacy.md").resolve().is_file()


def test_pip_git_spec_not_pypi() -> None:
    spec = pip_git_spec(extra="mcp")
    assert spec.startswith("portable-context[mcp] @ git+https://github.com/")
    assert "pypi" not in spec.lower()
    result = CliRunner().invoke(main, ["mcp", "--help"])
    assert result.exit_code == 0


def test_providers_yaml_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "portable-context"
    cfg.mkdir()
    (cfg / "providers.yaml").write_text("default: openai\n", encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("PCTX_PROVIDER", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-" + ("z" * 24))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    resolved = resolve_provider(provider=None, instance_config={})
    assert resolved.provider == "anthropic"


def test_supersede_option_marks_old_note(jordan: Path) -> None:
    old = jordan / "profile" / "fact.old-note.md"
    old.write_text(
        "---\ntype: fact\nid: fact.old-note\ntitle: Old\n"
        "permalink: fact-old-note\nstatus: active\nprivacy: public_ok\n"
        "---\n\nOld body.\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "fact",
            "--id",
            "fact.new-note",
            "--title",
            "New",
            "--action",
            "supersede",
            "--supersedes",
            "fact.old-note",
            "--body",
            "Replacement.",
        ],
    )
    assert result.exit_code == 0, result.output
    proposal = Path(result.output.strip().splitlines()[-1])
    meta, _ = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert meta.get("supersedes") == ["fact.old-note"]
    dest = apply_proposal(jordan, proposal)
    assert dest.name.startswith("fact.new-note")
    assert not old.exists()
    archived = list((jordan / "archive").glob("*.md"))
    assert archived
    ameta, _ = split_frontmatter(archived[0].read_text(encoding="utf-8"))
    assert ameta["status"] == "superseded"
    assert ameta.get("superseded_by") == "fact.new-note"


def test_read_note_no_bare_filename(jordan: Path) -> None:
    text = read_note(jordan, "profile/identity.md")
    assert "Jordan Vale" in text
    with pytest.raises((FileNotFoundError, PermissionError, ValueError)):
        read_note(jordan, "identity.md")


def test_readme_drops_public_not_private() -> None:
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "public, not private" not in readme
    assert "pctx schema" not in readme
