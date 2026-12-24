"""Review #32: JSON-escape redact idempotence, bare YAML props, indent-only body."""

from __future__ import annotations

import random
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_PW = "pass" + "word"
_FISH = "sword" + "fish"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert redact(out) == out, (blob, out, redact(out))
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_json_escaped_redact_is_idempotent() -> None:
    cases = [
        _PW + ': "n/a"\\n  ' + _A,
        _PW + ': ""\\n  ' + _FISH,
        _PW + ": |\n\\n  " + _A,
    ]
    for blob in cases:
        needle = _A if _A in blob else _FISH
        _assert_flagged(blob, needle)
        out = redact(blob)
        assert "\\n[REDACTED:" in out or out.count("[REDACTED:") >= 1, (blob, out)
        assert redact(out) == out, (blob, out, redact(out))


def test_bare_yaml_anchor_tag_alias_opens_body() -> None:
    cases = [
        _PW + ": &a\n  " + _FISH,
        _PW + ": !!str\n  " + _FISH,
        _PW + ": *a\n  " + _FISH,
        "- " + _PW + ": &a\n    " + _FISH,
        _PW + ": &a\\n  " + _FISH,
        _PW + ": !!str\\n  " + _FISH,
        _PW + ": *a\\n  " + _FISH,
        "- " + _PW + ": &a\\n    " + _FISH,
    ]
    for blob in cases:
        _assert_flagged(blob, _FISH)


def test_same_indent_plain_line_is_not_body() -> None:
    for blob in (
        _PW + ": |\n" + _A,
        _PW + ": |\n" + _FISH,
    ):
        out = redact(blob)
        assert redact(out) == out
        # Column-0 after the key is a dedent, not a body line.
        needle = _A if _A in blob else _FISH
        assert needle in out, (blob, out)


def test_redact_idempotent_over_json_escape_fuzz() -> None:
    rng = random.Random(32)
    secrets = (_A, "hunter2", _FISH)
    blobs = [
        _PW + ': "n/a"\\n  ' + _A,
        _PW + ': ""\\n  ' + _FISH,
        _PW + ": |\n\\n  " + _A,
        _PW + " =\\n    \"\"\\n    " + _A,
        _PW + ": n/a\\n  " + _FISH,
        _PW + ": |\n  " + _A,
        _PW + ": &a\n  " + _FISH,
        _PW + ": !!str\\n  " + _A,
    ]
    for _ in range(80):
        needle = rng.choice(secrets)
        kind = rng.randint(0, 6)
        if kind == 0:
            blobs.append(_PW + ': "n/a"\\n  ' + needle)
        elif kind == 1:
            blobs.append(_PW + ': ""\\n  ' + needle)
        elif kind == 2:
            blobs.append(_PW + ": |\n\\n  " + needle)
        elif kind == 3:
            blobs.append(_PW + ": n/a\\n  " + needle)
        elif kind == 4:
            blobs.append(_PW + " =\\n    n/a\\n    " + needle)
        elif kind == 5:
            blobs.append(_PW + ": |\\n  " + needle)
        else:
            blobs.append(_PW + ": &a\\n  " + needle)
    dummy = Path("<mem>")
    for blob in blobs:
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        findings = findings_from_text(dummy, blob)
        for secret in secrets:
            if secret in blob:
                assert findings, blob
                assert secret not in out, (blob, out)
                for finding in findings:
                    assert secret not in finding.format()
                    assert secret not in finding.message
