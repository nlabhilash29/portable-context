"""Review #31: no fence mode, seq-key indent, JSON-escape redact idempotence."""

from __future__ import annotations

import random
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_PW = "pass" + "word"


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


def test_fence_does_not_swallow_dedented_keys() -> None:
    blob = _PW + ": |\n  ```\n  hunter\nuser: alice\nhost: db.local"
    _assert_flagged(blob, "hunter")
    out = redact(blob)
    assert "user: alice" in out
    assert "host: db.local" in out


def test_column0_fence_ends_body() -> None:
    blob = _PW + ": |\n  hunter\n```\nuser: alice"
    _assert_flagged(blob, "hunter")
    out = redact(blob)
    assert "user: alice" in out
    assert "```" in out


def test_seq_item_key_indent_keeps_sibling() -> None:
    blob = "items:\n  - " + _PW + ":\n      hunter\n    user: alice"
    _assert_flagged(blob, "hunter")
    assert "user: alice" in redact(blob)

    dash = "- " + _PW + ": |\n    hunter\n  user: alice\nhost: db"
    _assert_flagged(dash, "hunter")
    out = redact(dash)
    assert "user: alice" in out
    assert "host: db" in out


def test_json_escaped_redact_preserves_intro_newline() -> None:
    blob = _PW + " =\\n    \"\"\\n    " + _A
    _assert_flagged(blob, _A)
    out = redact(blob)
    assert "\\n    \"\"" in out
    assert redact(out) == out

    nested = (
        '"' + _PW + '":\\n  user: alice\\n      - ' + _A
        + "\\nuser: alice\\nhost: db.local"
    )
    _assert_flagged(nested, _A)
    out = redact(nested)
    assert "host: db.local" in out
    assert redact(out) == out


def test_yaml_anchor_tag_placeholder_and_fence_info_flag() -> None:
    fish = "sword" + "fish"
    cases = [
        _PW + ": &a |\n  " + fish,
        _PW + ": !!str |\n  " + fish,
        _PW + ": |2-\n  " + fish,
        _PW + ": >2+\n  " + fish,
        _PW + ": n/a\n  " + fish,
        _PW + ': "n/a"\n  ' + fish,
        _PW + ": null\n  " + fish,
        _PW + ": |\n  ```" + fish,
        _PW + ": |\n  ~~~" + fish,
        _PW + ": |\n  ``` " + _A,
        _PW + ": |\n  user:\n  " + fish,
        _PW + ": >\n  note:\n  " + fish,
        _PW + ":\n  inner:\n    " + fish,
    ]
    for blob in cases:
        needle = _A if _A in blob else fish
        _assert_flagged(blob, needle)


def test_unindented_fence_secret_still_flagged() -> None:
    blob = "client_sec" + "ret:\n```\n" + _A + "\n```"
    _assert_flagged(blob, _A)


def test_redact_idempotent_over_password_fuzz() -> None:
    rng = random.Random(31)
    secrets = (_A, "hunter2", "sword" + "fish")
    fences = ("```", "~~~")
    blobs = [
        _PW + ": |\n  ```\n  hunter\nuser: alice\nhost: db.local",
        _PW + ": |\n  hunter\n```\nuser: alice",
        "items:\n  - " + _PW + ":\n      hunter\n    user: alice",
        "- " + _PW + ": |\n    hunter\n  user: alice\nhost: db",
        _PW + " =\\n    \"\"\\n    " + _A,
        '"' + _PW + '":\\n  user: alice\\n      - ' + _A + "\\nuser: alice\\nhost: db.local",
        "client_sec" + "ret:\n```\n" + _A + "\n```",
        _PW + ":\n  ```\n  n/a\n  " + _A + "\n  ```",
        _PW + ": |2\n  " + _A,
        _PW + ":\n  - n/a\n    " + _A,
    ]
    for _ in range(40):
        secret = rng.choice(secrets)
        mark = rng.choice(fences)
        indent = "  " * rng.randint(0, 3)
        kind = rng.randint(0, 5)
        if kind == 0:
            blobs.append(indent + _PW + ": |\n" + indent + "  " + secret + "\nuser: alice")
        elif kind == 1:
            blobs.append(indent + _PW + ":\n" + indent + "  " + mark + "\n" + indent + "  " + secret)
        elif kind == 2:
            blobs.append("- " + _PW + ":\n    " + secret + "\n  user: alice")
        elif kind == 3:
            blobs.append(_PW + " =\\n    n/a\\n    " + secret)
        elif kind == 4:
            blobs.append(_PW + ": |\n  " + secret + "\n```\nuser: alice")
        else:
            blobs.append("  - " + _PW + ": |\n      " + secret + "\n    user: alice\nhost: db")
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
