"""Deterministic redaction on every instance write path."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.hook import enqueue as hook_enqueue
from portable_context.inbox import apply_proposal, propose
from portable_context.initcmd import init_instance
from portable_context.mcp_tools import propose_update
from portable_context.scan import (
    decode_candidates,
    findings_from_text,
    redact,
    scan_proposal_text,
    scan_tree,
)

EMAIL = "riya.k@" + "secretmail.invalid"
PHONE = "+91" + "98" + "76543210"
AADHAAR_DIGITS = "2345" + " 6789 " + "0123"
AADHAAR = "aadhaar " + AADHAAR_DIGITS
PAN = "ABCDE" + "1234" + "F"
KEY = "sk-proj-" + ("WxyzAB" * 4)

VERBATIM = (EMAIL, PHONE, AADHAAR_DIGITS, PAN, KEY)


def pii_blob() -> str:
    return f"contact {EMAIL} phone {PHONE} id {AADHAAR} pan {PAN} key {KEY}"


def assert_redacted(text: str) -> None:
    for token in VERBATIM:
        assert token not in text, token
    assert KEY not in text
    assert EMAIL not in text


def test_redact_replaces_each_rule() -> None:
    out = redact(pii_blob())
    assert_redacted(out)
    assert "[REDACTED:email]" in out
    assert "[REDACTED:phone]" in out
    assert "[REDACTED:aadhaar]" in out
    assert "[REDACTED:pan]" in out
    assert "[REDACTED:openai_api_key]" in out
    allowed = "user@" + "example.com"
    assert allowed in redact("mail " + allowed + " ok")


def test_hook_enqueue_redacts_payload(jordan: Path) -> None:
    dest = hook_enqueue(harness="cursor", payload_text=pii_blob(), instance_path=jordan)
    assert dest is not None
    text = dest.read_text(encoding="utf-8")
    assert_redacted(text)
    assert dest.parent == jordan / "inbox" / "raw"


def test_inbox_propose_redacts(jordan: Path) -> None:
    dest = propose(
        jordan,
        meta={"type": "fact", "id": "fact.pii", "title": "PII", "privacy": "instance_only"},
        body=pii_blob(),
        harness="manual",
    )
    text = dest.read_text(encoding="utf-8")
    assert_redacted(text)


def test_mcp_propose_update_redacts(jordan: Path) -> None:
    dest = propose_update(
        jordan,
        type="fact",
        id="fact.mcp-pii",
        title="PII",
        body=pii_blob(),
    )
    assert_redacted(dest.read_text(encoding="utf-8"))


def test_inbox_apply_refuses_unredacted_pii(jordan: Path) -> None:
    proposal = jordan / "inbox" / "2026-12-23-manual-pii.md"
    proposal.write_text(
        "---\n"
        "action: add\nharness: manual\ntype: fact\nid: fact.raw-pii\n"
        "title: Raw PII\npermalink: fact-raw-pii\nstatus: draft\n"
        "privacy: instance_only\ngenerated: true\nverified: false\n"
        "---\n\n"
        f"{pii_blob()}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="privacy scan"):
        apply_proposal(jordan, proposal)
    assert not (jordan / "profile" / "fact.raw-pii.md").exists()


def test_distill_redacts_transcript_and_output(jordan: Path, tmp_path: Path) -> None:
    transcript = tmp_path / "session.md"
    transcript.write_text(f"note: {pii_blob()}\n", encoding="utf-8")
    captured: dict[str, str] = {}
    items = {
        "items": [
            {
                "type": "lesson",
                "id": "lesson.pii",
                "title": "PII lesson",
                "body": pii_blob(),
                "confidence": "low",
                "privacy_guess": "instance_only",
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
        assert captured["body"]
        assert_redacted(captured["body"])
        proposals = list((jordan / "inbox").glob("*-distill.md"))
        assert proposals
        assert_redacted(proposals[0].read_text(encoding="utf-8"))
    finally:
        server.shutdown()
        server.server_close()


CUSTOM = "XylophoneVaultTerm"


def _enable_extra(root: Path, term: str = CUSTOM) -> None:
    path = root / "context.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace("deny_patterns_extra: []", f'deny_patterns_extra: ["{term}"]')
    path.write_text(text, encoding="utf-8")


def test_init_instance_scan_flags_email_and_phone(tmp_path: Path) -> None:
    dest = init_instance(dest=tmp_path / "inst")
    concept = dest / "profile" / "working-style.md"
    concept.write_text(
        concept.read_text(encoding="utf-8") + f"\n- mail {EMAIL} call {PHONE}\n",
        encoding="utf-8",
    )
    findings = scan_tree(dest, public=False)
    rules = {f.rule for f in findings}
    assert "email" in rules
    assert "phone" in rules
    result = CliRunner().invoke(main, ["scan", "--path", str(dest)])
    assert result.exit_code == 1
    assert "email" in result.output or "email" in (result.stderr or "")


def test_extra_denylist_honored_on_every_write_path(jordan: Path) -> None:
    _enable_extra(jordan)
    blob = f"remember {CUSTOM} please"

    raw = hook_enqueue(harness="cursor", payload_text=blob, instance_path=jordan)
    assert raw is not None
    assert CUSTOM not in raw.read_text(encoding="utf-8")
    assert "[REDACTED:extra_denylist]" in raw.read_text(encoding="utf-8")

    proposed = propose(
        jordan,
        meta={"type": "fact", "id": "fact.extra", "title": "Extra", "privacy": "instance_only"},
        body=blob,
        harness="manual",
    )
    assert CUSTOM not in proposed.read_text(encoding="utf-8")

    mcp = propose_update(jordan, type="fact", id="fact.mcp-extra", title="Extra", body=blob)
    assert CUSTOM not in mcp.read_text(encoding="utf-8")

    hand = jordan / "inbox" / "hand-extra.md"
    hand.write_text(
        "---\naction: add\nharness: manual\ntype: fact\nid: fact.hand-extra\n"
        "title: Extra\npermalink: fact-hand-extra\nstatus: draft\n"
        "privacy: instance_only\ngenerated: true\nverified: false\n"
        f"---\n\n{blob}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="extra_denylist"):
        apply_proposal(jordan, hand)
    assert scan_proposal_text(blob, instance_root=jordan)


def test_scan_decodes_utf16_and_latin1(tmp_path: Path) -> None:
    email = "ada@" + "enc.invalid"
    payload = f"contact {email}\n"
    (tmp_path / "utf16-bom.md").write_bytes(b"\xff\xfe" + payload.encode("utf-16-le"))
    (tmp_path / "utf16-le.md").write_bytes(payload.encode("utf-16-le"))
    (tmp_path / "latin1.md").write_bytes(("caf\xe9 " + email + "\n").encode("latin-1"))
    findings = scan_tree(tmp_path, public=False)
    files = {f.path.name for f in findings if f.rule == "email"}
    assert files >= {"utf16-bom.md", "latin1.md"}
    assert any(
        f.rule == "blocked_binary" and f.path.name == "utf16-le.md" for f in findings
    )


def test_scan_injection_per_broadened_rule(tmp_path: Path) -> None:
    cases = {
        "otp_phrase": "verification code " + "123456",
        "phone": "+91 (" + "98765) " + "43210",
    }
    cases["github_" + "token"] = "gho_" + ("A" * 36)
    cases["github_" + "token_ghu"] = "ghu_" + ("B" * 36)
    cases["github_" + "token_ghr"] = "ghr_" + ("C" * 36)
    cases["github_" + "token_ghs"] = "ghs_" + ("D" * 36)
    cases["huggingface_" + "token"] = "hf_" + ("G" * 32)
    cases["google_" + "api_" + "key"] = "AIza" + ("E" * 35)
    cases["groq_" + "api_" + "key"] = "gsk_" + ("F" * 32)
    cases["xai_" + "api_" + "key"] = "xai-" + ("H" * 32)
    cases["anthropic_" + "api_" + "key"] = "sk-ant-" + ("J" * 24)
    cases["aws_secret_access_" + "key"] = "aws_secret_access_key" + "=" + ("K" * 40)
    cases["password_" + "assignment"] = "password" + ": " + "hunter2-not-placeholder"
    expected_rule = {
        "github_token_ghu": "github_token",
        "github_token_ghr": "github_token",
        "github_token_ghs": "github_token",
    }
    for name, token in cases.items():
        path = tmp_path / f"{name}.md"
        path.write_text(f"leak {token}\n", encoding="utf-8")
        findings = scan_tree(tmp_path, public=False)
        rule = expected_rule.get(name, name)
        hits = [f for f in findings if f.path == path and f.rule == rule]
        assert hits, f"{name}: expected {rule} in {[f.rule for f in findings if f.path == path]}"
        assert token not in redact(path.read_text(encoding="utf-8"))


def test_password_assignment_skips_literals_prose_and_pwd() -> None:
    safe = [
        "secret: false",
        "secret: true",
        "secret: none",
        "secret: null",
        "secret: []",
        'secret: ""',
        "password: null",
        "pwd: ~",
        "secret: $FOO",
        "secret: ${NAME}",
        "password: $(cmd)",
        "password: <placeholder>",
        "password: ***",
        "password: str",
        "password: Optional[str]",
        "password: required",
        "password: os.environ['X']",
        "password: os.getenv('X')",
        "api_key: process.env.X",
        "password: req.body.password",
        "password: config.password",
        "export PWD=/home/box",
    ]
    dummy = Path("<mem>")
    for line in safe:
        assert findings_from_text(dummy, line) == [], line
        assert redact(line) == line, line


def test_password_assignment_catches_prefixed_keys() -> None:
    cases = [
        "DB_" + "PASSWORD" + "=" + "abc123",
        "db_" + "password" + ": " + "abc123",
        "client_" + "secret" + ": " + "abc123",
    ]
    dummy = Path("<mem>")
    for line in cases:
        rules = {f.rule for f in findings_from_text(dummy, line)}
        assert "password_assignment" in rules, line
        assert "abc123" not in redact(line)


def test_phone_and_aadhaar_skip_uuid_sha_and_long_digit_runs() -> None:
    dummy = Path("<mem>")
    uuid = "550e8400-e29b-41d4-a716-446655440000"
    sha = "aa" + "98765" + "43210" + ("b" * 28)
    order = "order " + ("9" * 14)
    for line in (uuid, sha, order, "Check a/c settings page."):
        rules = {f.rule for f in findings_from_text(dummy, line)}
        assert "phone" not in rules, line
        assert "aadhaar" not in rules, line
        assert redact(line) == line

    phone = "+91 (" + "98765) " + "43210"
    grouped = "98" + "765-43" + "210"
    aadhaar = "aadhaar " + "2345 " + "6789 " + "0123"
    assert "phone" in {f.rule for f in findings_from_text(dummy, "call " + phone)}
    assert "phone" in {f.rule for f in findings_from_text(dummy, "call " + grouped)}
    assert "aadhaar" in {f.rule for f in findings_from_text(dummy, aadhaar)}


def test_otp_allows_filler_words() -> None:
    dummy = Path("<mem>")
    lines = [
        "Your OTP is " + "847291",
        "OTP is " + "847291",
        "verification code is " + "123456",
    ]
    for line in lines:
        rules = {f.rule for f in findings_from_text(dummy, line)}
        assert "otp_phrase" in rules, line
        redacted = redact(line)
        assert "847291" not in redacted
        assert "123456" not in redacted or "123456" not in line


def test_decode_utf16_odd_length_still_scans(tmp_path: Path) -> None:
    email = "ada@" + "odd.invalid"
    payload = f"contact {email}".encode("utf-16-le")
    odd = payload[:-1]
    bom_odd = b"\xff\xfe" + odd
    unpaired = b"\xff\xfe\x00\xd8" + payload
    utf32_trunc = b"\xff\xfe\x00\x00" + f"contact {email}".encode("utf-32-le")[:-1]
    samples = {
        "odd-le.md": odd,
        "odd-bom.md": bom_odd,
        "unpaired.md": unpaired,
        "utf32-trunc.md": utf32_trunc,
    }
    for name, blob in samples.items():
        decode_candidates(blob)
        (tmp_path / name).write_bytes(blob)
    findings = scan_tree(tmp_path, public=False)
    files = {f.path.name for f in findings if f.rule == "email"}
    assert files >= {"odd-bom.md", "unpaired.md", "utf32-trunc.md"}
    assert any(
        f.rule == "blocked_binary" and f.path.name == "odd-le.md" for f in findings
    )
