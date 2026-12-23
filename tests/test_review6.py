"""Review #6: fail-closed scanner, updates, pull auth, read_note, simplifications."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.concept import split_frontmatter
from portable_context.inbox import apply_proposal, propose
from portable_context.mcp_tools import read_note
from portable_context.pull import clone_or_fetch
from portable_context.scan import (
    decode_candidates,
    findings_from_text,
    load_denylist,
    redact,
    scan_tree,
)


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def test_committed_denylist_is_synthetic() -> None:
    terms = load_denylist()
    joined = "\n".join(terms)
    assert "Jane" + " Example" in joined
    assert "Example" + "Corp" in joined


def test_public_denylist_env_and_local_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = "UniqueLocalEmployer"
    monkeypatch.setenv("PCTX_PUBLIC_DENYLIST", extra + ",OtherLocalMark")
    (tmp_path / "note.md").write_text(f"mention {extra} here\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=True)
    assert any(f.rule == "public_denylist" for f in findings)


def test_private_key_block_and_json_escaped_newlines() -> None:
    body = "MII" + "eFakeBody"
    pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + body
        + "\n-----END "
        + "RSA PRIVATE KEY-----"
    )
    assert "private_key" in _rules(pem)
    assert body not in redact(pem)
    assert "BEGIN" not in redact(pem)
    escaped = (
        "-----BEGIN "
        + "EC PRIVATE KEY-----\\n"
        + body
        + "\\n-----END "
        + "EC PRIVATE KEY-----"
    )
    assert "private_key" in _rules('{"k":"' + escaped + '"}')
    assert body not in redact(escaped)
    pgp = (
        "-----BEGIN "
        + "PGP PRIVATE KEY BLOCK-----\n"
        + body
        + "\n-----END "
        + "PGP PRIVATE KEY BLOCK-----"
    )
    assert "private_key" in _rules(pgp)
    truncated = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + body
    assert "private_key" in _rules(truncated)
    assert body not in redact(truncated)


def test_assignment_json_env_quoted_and_url_userinfo() -> None:
    val = "s3cret" + "pass99"
    json_blob = '{"' + "password" + '": "' + val + '"}'
    assert "password_assignment" in _rules(json_blob)
    assert val not in redact(json_blob)
    token = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    blob = '{"' + "api_key" + '": "' + token + '"}'
    assert _rules(blob) & {"password_assignment", "high_entropy_secret"}
    assert token not in redact(blob)
    escaped = '\\"' + "password" + '\\": \\"' + val + '\\"'
    assert "password_assignment" in _rules(escaped)
    assert val not in redact(escaped)
    for line in (
        "MYSQL_ROOT_" + "PASSWORD" + "=" + val,
        "DJANGO_" + "SECRET_KEY" + "=" + val,
        "SECRET_" + "KEY" + "=" + val,
        "PG" + "PASSWORD" + "=" + val,
    ):
        assert "password_assignment" in _rules(line), line
        assert val not in redact(line)
    quoted = "password" + ' = "correct horse battery"'
    assert "password_assignment" in _rules(quoted)
    assert "correct horse battery" not in redact(quoted)
    url = "https://user:" + val + "@db.example.com/x"
    assert "url_userinfo" in _rules(url)
    redacted = redact(url)
    assert val not in redacted
    assert "user:" in redacted
    assert "@db.example.com" in redacted


def test_password_fail_closed_flags_prose_and_dollar_secret() -> None:
    cases = [
        "password" + ": sunshine later",
        "password" + ": correct horse battery",
        "Password" + ": iloveyou.",
        "secret" + " = banana?",
        "client_" + "secret" + ": changeme.",
        "password" + ": $ecretPass1",
    ]
    dummy = Path("<mem>")
    for line in cases:
        rules = {f.rule for f in findings_from_text(dummy, line)}
        assert "password_assignment" in rules, line
        assert redact(line) != line


def test_phone_and_aadhaar_digit_guards_still_skip_uuid_hex() -> None:
    dummy = Path("<mem>")
    uuid = "550e8400-e29b-41d4-a716-446655440000"
    sha = "aa" + "98765" + "43210" + ("b" * 28)
    order = "order " + ("9" * 14)
    for line in (uuid, sha, order):
        rules = {f.rule for f in findings_from_text(dummy, line)}
        assert "phone" not in rules, line
        assert "aadhaar" not in rules, line
        assert redact(line) == line

    must_phone = [
        "call-" + "98765" + "43210",
        "Mob-" + "98765" + "43210",
        "call-" + "98765" + " 43210",
        "98765" + "43210" + "-home",
        "a" + "98765" + "43210",
    ]
    for line in must_phone:
        assert "phone" in {f.rule for f in findings_from_text(dummy, line)}, line

    aadhaar_id = "2345" + "6789" + "0123"
    spaced = "2345 " + "6789 " + "0123"
    assert "aadhaar" in _rules("aadhaar-" + aadhaar_id)
    assert "aadhaar" in _rules("Aadhaar number: " + spaced)
    assert "aadhaar" in _rules("Aadhaar No. " + spaced)
    assert "aadhaar" in _rules("Aadhaar is " + spaced)
    assert "aadhaar" in _rules("ref-" + spaced)


def test_otp_three_fillers_and_onetime_spellings() -> None:
    lines = [
        "one-time code is " + "998877",
        "one time code is " + "998877",
        "onetime code " + "998877",
        "OTP for login is: " + "482913",
    ]
    for line in lines:
        assert "otp_phrase" in _rules(line), line
        assert redact(line) != line


def test_email_skips_retina_assets_and_ssh_remotes() -> None:
    dummy = Path("<mem>")
    safe = [
        "icon@2x.png",
        "hero@3x.jpg",
        "git@gitlab.com:group/repo.git",
        "deploy@192.168.1.1:opt/app",
    ]
    for line in safe:
        assert findings_from_text(dummy, line) == [], line
        assert redact(line) == line
    real = "ada@" + "corp.invalid"
    assert "email" in _rules("mail " + real)


def test_scan_dedupes_decode_views_by_rule_and_line(tmp_path: Path) -> None:
    email = "ada@" + "dup.invalid"
    payload = b"\xff\xfe" + f"contact {email}\n".encode("utf-16-le")
    path = tmp_path / "wide.md"
    path.write_bytes(payload)
    views = decode_candidates(payload)
    assert len(set(views)) >= 2
    findings = [f for f in scan_tree(tmp_path, public=False) if f.rule == "email"]
    assert len(findings) == 1


def test_inbox_update_preserves_unspecified_frontmatter(jordan: Path) -> None:
    dest = jordan / "profile" / "fact.keep-meta.md"
    dest.write_text(
        "---\n"
        "type: fact\nid: fact.keep-meta\ntitle: Original\n"
        "permalink: fact-keep-meta\nstatus: active\n"
        "created_at: 2020-01-01\nupdated_at: 2020-01-02\n"
        "privacy: public_ok\ngenerated: false\nverified: true\ncore: true\n"
        "---\n\nOriginal body.\n",
        encoding="utf-8",
    )
    proposal = propose(
        jordan,
        meta={"type": "fact", "id": "fact.keep-meta", "title": "New title"},
        body="Updated body.\n",
        harness="manual",
        action="update",
    )
    raw_meta, _ = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert "core" not in raw_meta
    assert "privacy" not in raw_meta
    assert "generated" not in raw_meta
    applied = apply_proposal(jordan, proposal)
    meta, body = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert meta["title"] == "New title"
    assert meta["created_at"] == "2020-01-01"
    assert meta["generated"] is False
    assert meta["verified"] is True
    assert meta["privacy"] == "public_ok"
    assert meta["core"] is True
    assert "Updated body" in body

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
            "fact.keep-meta",
            "--title",
            "CLI title",
            "--action",
            "update",
            "--body",
            "CLI body",
        ],
    )
    assert result.exit_code == 0, result.output
    cli_path = Path(result.output.strip().splitlines()[-1])
    cli_meta, _ = split_frontmatter(cli_path.read_text(encoding="utf-8"))
    assert "core" not in cli_meta


def test_github_token_uses_basic_x_access_token(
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
    token_value = "tok_" + "secret_value"
    monkeypatch.setenv("PCTX_GITHUB_TOKEN", token_value)
    dest = tmp_path / "fresh"
    clone_or_fetch("owner/repo", dest)
    kind = "x-access-" + "token"
    blob = base64.b64encode((kind + ":" + token_value).encode()).decode()
    header = "http.https://github.com/.extraHeader=" + "Authorization: " + "Basic " + blob
    joined = [" ".join(c) for c in captured]
    assert any(header in row for row in joined)
    assert all("http.extraHeader=" not in row or "github.com" in row for row in joined)
    assert all(token_value not in row.replace(blob, "") for row in joined)
    assert all("Bearer " not in row for row in joined)

    captured.clear()
    existing = tmp_path / "existing"
    existing.mkdir()
    (existing / ".git").mkdir()
    clone_or_fetch("owner/repo", existing)
    joined = [" ".join(c) for c in captured]
    assert any(" fetch " in f" {row} " or row.split()[-3:] == ["fetch", "--all", "--prune"] or "fetch" in row.split() for row in joined)
    assert any(header in row for row in joined)
    config = existing / ".git" / "config"
    if config.is_file():
        assert token_value not in config.read_text(encoding="utf-8")


def test_read_note_only_concepts_never_env_git_raw(jordan: Path) -> None:
    text = read_note(jordan, "profile-identity")
    assert "Jordan Vale" in text
    by_path = read_note(jordan, "profile/identity.md")
    assert "Jordan Vale" in by_path
    (jordan / ".env").write_text("XTOKEN=1\n", encoding="utf-8")
    raw_dir = jordan / "inbox" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "capture.md").write_text("nope\n", encoding="utf-8")
    git_dir = jordan / ".git"
    git_dir.mkdir(exist_ok=True)
    (git_dir / "config").write_text("dummy=1\n", encoding="utf-8")
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, ".env")
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, "context.yaml")
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, "inbox/raw/capture.md")
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, ".git/config")


def test_compile_emits_chatgpt_slice_not_harness_previews(jordan: Path) -> None:
    written = compile_instance(jordan)
    assert "render/chatgpt-custom-instructions.txt" in written
    assert "render/AGENTS.md" not in written
    assert "render/CLAUDE.md" not in written
    assert "render/GEMINI.md" not in written
    assert not (jordan / "render" / "AGENTS.md").exists()
    assert (jordan / "render" / "chatgpt-custom-instructions.txt").is_file()
