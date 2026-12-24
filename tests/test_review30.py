"""Review #30: one fail-closed indent body walker for password keys."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"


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


def test_plain_words_after_placeholder_are_flagged() -> None:
    for blob in (
        "pass" + "word: |\n  n/a\n  swordfish",
        "pass" + "word: |-\n  n/a\n  swordfish",
        "pass" + "word: >\n  n/a\n  swordfish",
        "pass" + "word:\n  n/a\n  swordfish",
        "pass" + "word:\n  - n/a\n  - swordfish",
        "pass" + "word: |\n  n/a\n  hunter2",
        "pass" + "word: |\n  n/a\n  correct horse",
        "pass" + "word:\n  ```\n  n/a\n  swordfish\n  ```",
        "pass" + "word: |\n  n/a\n  timeout=30",
    ):
        needle = "sword" + "fish" if "sword" + "fish" in blob else (
            "hunter2" if "hunter2" in blob else (
                "correct horse" if "correct horse" in blob else "timeout=30"
            )
        )
        _assert_flagged(blob, needle)


def test_column0_hash_before_body_does_not_end_it() -> None:
    for blob in (
        "pass" + "word: |\n# comment\n  " + _A,
        "pass" + "word: |-\n# comment\n  " + _A,
        "pass" + "word: >\n# comment\n  " + _A,
        "pass" + "word: |\n# comment\n  --" + _A + "=1",
    ):
        _assert_flagged(blob, _A)


def test_hash_body_lines_carry_redaction() -> None:
    blob = "- pass" + "word:\n    # " + _A + "\n    --" + _A + "=1"
    _assert_flagged(blob, _A)
    two = "pass" + "word:\n  # " + _A + "\n  # " + _A
    _assert_flagged(two, _A)
    assert redact(two).count(_A) == 0


def test_sequence_item_continuation_lines_are_body() -> None:
    for blob in (
        "pass" + "word:\n  - ```\n    # " + _A,
        "pass" + "word:\n  -\n    ```\n    # " + _A,
        "pass" + "word:\n  - n/a\n    " + _A,
    ):
        _assert_flagged(blob, _A)


def test_more_indented_prose_after_password_key_is_flagged() -> None:
    _assert_flagged("- Pass" + "word:\\\n    stored in the vault", "stored in the vault")


def test_explicit_indent_digit_block_headers() -> None:
    for blob in (
        "pass" + "word: |2\n  " + _A,
        "pass" + "word: >2\n  " + _A,
        "pass" + "word: |2-\n  " + _A,
    ):
        _assert_flagged(blob, _A)


def test_nested_password_keys_are_linear() -> None:
    # Unbounded indent is quadratic in characters (the 51s-at-2k shape).
    blob = "".join("  " * i + "pass" + "word: |\n" for i in range(2000))
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), blob)
    assert time.perf_counter() - t0 < 5.0
    nxt = "".join("  " * i + "pass" + "word:\n" for i in range(2000))
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), nxt)
    assert time.perf_counter() - t0 < 5.0
    many = "".join("  " * min(i, 32) + "pass" + "word: |\n" for i in range(20000))
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), many)
    assert time.perf_counter() - t0 < 5.0


def test_card_group_lines_are_linear() -> None:
    blob = ("1234 56" + "78 90" + "12 3456\n") * 50000
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), blob)
    assert time.perf_counter() - t0 < 15.0
