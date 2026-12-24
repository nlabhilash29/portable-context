"""Review #33: JSON-view span end must not eat trailing \\n/\\r/\\t; verbatim tags."""

from __future__ import annotations

import random
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_PW = "pass" + "word"
_FISH = "sword" + "fish"
_RED = "[REDACTED:password_assignment]"


def _assert_stable(blob: str) -> str:
    out = redact(blob)
    assert redact(out) == out, (blob, out, redact(out))
    return out


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = _assert_stable(blob)
    for needle in secrets:
        assert needle not in out, (blob, out, needle)
        for finding in findings:
            assert needle not in finding.format(), (blob, finding.format(), needle)
            assert needle not in finding.message, (blob, finding.message, needle)


def test_json_view_span_end_leaves_trailing_escape() -> None:
    already = [
        "client_sec" + "ret:\n  inner:\n\\n" + _RED,
        _PW + ":\n  inner:\n\\n" + _RED,
        _PW + ": n/a\n\\t" + _A + "\n  n/a\n\\n\\n\\n" + _RED,
    ]
    for blob in already:
        _assert_stable(blob)
        out = redact(blob)
        assert "\\n" + _RED in out or "\\t" in out or _RED in out, (blob, out)

    quoted = _PW + ': ""\\n  TBD\\n  user: alice'
    _assert_flagged(quoted, "alice")
    out = redact(quoted)
    assert "TBD" in out, (quoted, out)
    assert "TBD" in redact(out)

    seq = _PW + ': ""\\n  - n/a\\r\\n  \\t' + _FISH
    _assert_flagged(seq, _FISH)
    out = redact(seq)
    assert "- n/a" in out, (seq, out)
    assert "- n/a" in redact(out)


def test_verbatim_yaml_tag_opens_body() -> None:
    blob = _PW + ": !<tag:x>\n  " + _FISH
    _assert_flagged(blob, _FISH)


def test_redact_idempotent_over_literal_escape_fuzz() -> None:
    rng = random.Random(33)
    secrets = (_A, "hunter2", _FISH)
    blobs = [
        "client_sec" + "ret:\n  inner:\n\\n" + _RED,
        _PW + ":\n  inner:\n\\n" + _RED,
        _PW + ": n/a\n\\t" + _A + "\n  n/a\n\\n\\n\\n" + _RED,
        _PW + ': ""\\n  TBD\\n  user: alice',
        _PW + ': ""\\n  - n/a\\r\\n  \\t' + _FISH,
        _PW + ": !<tag:x>\n  " + _FISH,
        _PW + ":\n  inner:\n\\n  " + _A,
        _PW + ":\n  " + _A + "\n\\nuser: alice",
        _PW + ": |\n  " + _FISH + "\n\\tuser: alice",
    ]
    for _ in range(60):
        needle = rng.choice(secrets)
        esc = rng.choice(("\\n", "\\r", "\\t"))
        kind = rng.randint(0, 5)
        if kind == 0:
            blobs.append(_PW + ":\n  inner:\n" + esc + _RED)
        elif kind == 1:
            blobs.append(_PW + ":\n  " + needle + "\n" + esc + "user: alice")
        elif kind == 2:
            blobs.append(_PW + ': ""\\n  TBD\\n  ' + needle)
        elif kind == 3:
            blobs.append(_PW + ': ""\\n  - n/a\\r\\n  ' + esc + needle)
        elif kind == 4:
            blobs.append(_PW + ": n/a\n" + esc + needle + "\n  n/a\n" + esc + esc + _RED)
        else:
            blobs.append("  " + _PW + ":\n    " + needle + "\n" + esc + "host: db")
    dummy = Path("<mem>")
    for blob in blobs:
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        findings = findings_from_text(dummy, blob)
        for needle in secrets:
            if needle not in blob:
                continue
            # Dedented secrets after a literal \\n/\\r/\\t are outside the body.
            in_body = ("  " + needle) in blob or ("\\t" + needle) in blob
            if not in_body:
                continue
            assert findings, blob
            assert needle not in out, (blob, out)
            for finding in findings:
                assert needle not in finding.format()
                assert needle not in finding.message
