"""Review #8: scanner boundaries/spans/YAML/OTP and inbox write-path defaults."""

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
from portable_context.scan import LINE_SCAN_LIMIT, findings_from_text, redact


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def _pem_block() -> str:
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    end = "-----END " + "PRIVATE KEY-----"
    return begin + "\n" + "MIIB" + ("abcd" * 20) + "\n" + end


def test_json_escaped_newline_is_prefix_otp_assignment_pan_boundary() -> None:
    sk = "sk-proj-" + ("WxyzAB" * 4)
    ghp = "ghp_" + ("A" * 36)
    pan = "ABCDE" + "1234" + "F"
    val = "hunter2"
    code = "482913"
    blobs = [
        json.dumps({"content": "creds:\n" + sk}),
        json.dumps({"content": "creds:\n" + ghp}),
        json.dumps({"content": "creds:\n" + pan}),
        json.dumps({"content": "creds:\npass" + "word: " + val}),
        json.dumps({"content": "creds:\n" + code + " is your OTP"}),
    ]
    for blob in blobs:
        assert "\\n" in blob
        out = redact(blob)
        assert sk not in out
        assert ghp not in out
        assert pan not in out
        assert val not in out
        assert code not in out
        assert "[REDACTED:" in out


def test_collapse_spans_merges_overlapping_private_key() -> None:
    pem = _pem_block()
    quoted = "APP_" + "SECRET" + "=\"" + pem + "\""
    labeled = "sec" + "ret: " + pem
    for blob in (quoted, labeled):
        out = redact(blob)
        assert "BEGIN" not in out
        assert "MIIB" not in out
        assert "PRIVATE KEY" not in out
        assert "[REDACTED:" in out


def test_long_line_does_not_disable_multiline_rules() -> None:
    filler = "n" * (LINE_SCAN_LIMIT + 100)
    assert len(filler) > LINE_SCAN_LIMIT
    pem = _pem_block()
    pem_text = filler + "\n" + pem
    pem_out = redact(pem_text)
    assert "BEGIN" not in pem_out
    assert "MIIB" not in pem_out
    val = "hunter2"
    pwd_text = filler + "\n" + "pass" + "word:\n  " + val
    assert val not in redact(pwd_text)
    assert "password_assignment" in _rules(pwd_text)


def test_aadhaar_aadhar_and_card_filler() -> None:
    num = "234123412346"
    for label in (
        "Aadhar number: ",
        "Aadhaar card number: ",
        "My Aadhaar card: ",
    ):
        blob = label + num
        assert "aadhaar" in _rules(blob), blob
        assert num not in redact(blob)


def test_spaced_api_secret_access_auth_keys() -> None:
    token = "9f8a7b6c5d4e3f2a1b0c"
    for label in (
        "API" + " key: ",
        "secret" + " key: ",
        "access" + " key: ",
        "auth" + " token: ",
    ):
        blob = label + token
        assert "password_assignment" in _rules(blob), blob
        assert token not in redact(blob)


def test_url_userinfo_empty_username() -> None:
    val = "s3cretpw"
    blob = "redis://:" + val + "@host"
    assert "url_userinfo" in _rules(blob)
    assert val not in redact(blob)


def test_trunk_zero_mobiles() -> None:
    rest = "98765" + "43210"
    grouped = "98765"
    tail = "43210"
    cases = (
        "0" + rest,
        "0" + grouped + " " + tail,
        "0" + grouped + "-" + tail,
    )
    for blob in cases:
        assert "phone" in _rules(blob), blob
        assert rest not in redact(blob) or grouped not in redact(blob)


def test_yaml_block_scalars_redact_indented_body() -> None:
    val = "hunter2"
    for indicator in ("|", ">", "|-", ">-"):
        blob = "pass" + "word: " + indicator + "\n  " + val + "\n"
        assert "password_assignment" in _rules(blob), blob
        assert val not in redact(blob)


def test_yaml_sequence_and_comment_continuation() -> None:
    val = "hunter2"
    cases = [
        "pass" + "word:\n- " + val,
        "db:\n  " + "pass" + "word:\n  - " + val,
        "pass" + "word:\n# c\n  " + val,
    ]
    for blob in cases:
        assert "password_assignment" in _rules(blob), blob
        assert val not in redact(blob)
    nested = "pass" + "word:\n  type: string"
    assert "password_assignment" in _rules(nested)
    assert "string" not in redact(nested)


def test_digits_first_otp() -> None:
    code = "482913"
    cases = [
        code + " is your OTP",
        code + " is your verification code",
        "Use " + code + " as your one-time password",
    ]
    for blob in cases:
        assert "otp_phrase" in _rules(blob), blob
        assert code not in redact(blob)


def test_redact_long_repeated_phone_line_under_three_seconds() -> None:
    chunk = "98765" + "43210" + " "
    line = chunk * 20000
    assert len(line) >= 220_000
    t0 = time.perf_counter()
    out = redact(line)
    assert time.perf_counter() - t0 < 3.0
    assert ("98765" + "43210") not in out


def test_cli_add_existing_empty_body_keeps_body(jordan: Path) -> None:
    dest = jordan / "profile" / "fact.keep-add-body.md"
    dest.write_text(
        "---\n"
        "type: fact\nid: fact.keep-add-body\ntitle: Original\n"
        "permalink: fact-keep-add-body\nstatus: active\n"
        "created_at: 2025-01-01\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nKeep this add-body.\n",
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "fact",
            "--id",
            "fact.keep-add-body",
            "--title",
            "CLI add title",
            "--action",
            "update",
            "--body",
            "",
        ],
    )
    assert result.exit_code == 0, result.output
    proposal = Path(result.output.strip().splitlines()[-1])
    _meta, body = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert "Keep this add-body" not in body
    applied = apply_proposal(jordan, proposal)
    am, ab = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert "Keep this add-body" in ab
    assert am["title"] == "CLI add title"


def test_new_concept_still_falls_back_title_to_body(jordan: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "fact",
            "--id",
            "fact.new-title-body",
            "--title",
            "Title as body",
            "--action",
            "add",
            "--body",
            "",
        ],
    )
    assert result.exit_code == 0, result.output
    proposal = Path(result.output.strip().splitlines()[-1])
    _meta, body = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert "Title as body" in body


def test_supersede_archives_before_write_same_dest(jordan: Path) -> None:
    atlas = jordan / "projects" / "atlas" / "context.md"
    assert atlas.is_file()
    old = atlas.read_text(encoding="utf-8")
    assert "id: project.atlas" in old
    proposal = propose(
        jordan,
        meta={
            "type": "project",
            "id": "work.atlas",
            "title": "Work Atlas",
            "project": "atlas",
            "supersedes": ["project.atlas"],
        },
        body="Replacement atlas body.\n",
        action="supersede",
    )
    dest = apply_proposal(jordan, proposal)
    assert dest == jordan / "projects" / "atlas" / "context.md"
    meta, body = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta["id"] == "work.atlas"
    assert "Replacement atlas body" in body
    archived = list((jordan / "archive").rglob("*.md"))
    assert archived
    archived_text = "\n".join(p.read_text(encoding="utf-8") for p in archived)
    assert "project.atlas" in archived_text
    assert "status: superseded" in archived_text


def test_supersede_refuses_occupied_dest_and_same_id(jordan: Path) -> None:
    lesson = jordan / "projects" / "atlas" / "knowledge" / "lesson.atlas-stay.md"
    lesson.parent.mkdir(parents=True, exist_ok=True)
    lesson.write_text(
        "---\n"
        "type: lesson\nid: lesson.atlas-stay\ntitle: Stay\n"
        "permalink: lesson-atlas-stay\nstatus: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nStay in atlas.\n",
        encoding="utf-8",
    )
    proposal = propose(
        jordan,
        meta={
            "type": "project",
            "id": "work.atlas",
            "title": "Clash",
            "project": "atlas",
            "supersedes": ["lesson.atlas-stay"],
        },
        body="Should not write.\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="occupied"):
        apply_proposal(jordan, proposal)
    same = propose(
        jordan,
        meta={
            "type": "project",
            "id": "project.atlas",
            "title": "Same",
            "project": "atlas",
            "supersedes": ["project.atlas"],
        },
        body="Loop.\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="equals a superseded id"):
        apply_proposal(jordan, same)


def test_permalink_derived_only_for_new_concepts(jordan: Path) -> None:
    dest = jordan / "profile" / "fact.hand-permalink.md"
    dest.write_text(
        "---\n"
        "type: fact\nid: fact.hand-permalink\ntitle: Original\n"
        "permalink: custom-hand-slug\nstatus: active\n"
        "created_at: 2025-01-01\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nOriginal body.\n",
        encoding="utf-8",
    )
    proposal = propose(
        jordan,
        meta={"type": "fact", "id": "fact.hand-permalink", "title": "Updated"},
        body="New body.\n",
        action="update",
    )
    pmeta, _ = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert "permalink" not in pmeta
    applied = apply_proposal(jordan, proposal)
    ameta, _ = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert ameta["permalink"] == "custom-hand-slug"

    fresh = propose(
        jordan,
        meta={"type": "fact", "id": "fact.fresh-link", "title": "Fresh"},
        body="Fresh body.\n",
        action="add",
    )
    fmeta, _ = split_frontmatter(fresh.read_text(encoding="utf-8"))
    assert fmeta.get("permalink") == "fact-fresh-link"


def test_distill_defaults_only_for_new_concepts(jordan: Path, tmp_path: Path) -> None:
    ident = "fact.keep-distill-defaults"
    dest = jordan / "profile" / f"{ident}.md"
    dest.write_text(
        "---\n"
        f"type: fact\nid: {ident}\ntitle: Original\n"
        f"permalink: {ident.replace('.', '-')}\nstatus: active\n"
        "confidence: high\n"
        "created_at: 2025-01-01\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nOriginal body.\n",
        encoding="utf-8",
    )
    transcript = tmp_path / "t.md"
    transcript.write_text("session notes\n", encoding="utf-8")
    items = {"items": [{"id": ident, "body": "Distill only body"}]}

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
    dmeta, dbody = split_frontmatter(distill_files[0].read_text(encoding="utf-8"))
    assert dmeta.get("title") != "Untitled"
    assert "title" not in dmeta
    assert "confidence" not in dmeta
    assert dmeta["type"] == "fact"
    assert "Distill only body" in dbody
    applied = apply_proposal(jordan, distill_files[0])
    meta, body = split_frontmatter(applied.read_text(encoding="utf-8"))
    assert meta["title"] == "Original"
    assert meta.get("confidence") == "high"
    assert meta["type"] == "fact"
    assert "Distill only body" in body
    assert "Original body" not in body
