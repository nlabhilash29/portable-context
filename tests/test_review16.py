"""Review #16: quoted/markup rest scan, skipped-value rest, leftover digits."""

from __future__ import annotations

from pathlib import Path

from portable_context.scan import findings_from_text, redact


def _assert_flagged(blob: str, secret: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert secret not in out, (blob, out)
    for finding in findings:
        assert secret not in finding.format(), (blob, finding.format())
        assert secret not in finding.message, (blob, finding.message)


def test_quoted_markup_and_colon_placeholder_ish_rest() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: 'n/a' " + leak,
        "pass" + 'word: "TBD" ' + leak,
        "pass" + "word: '?' " + leak,
        "pass" + "word: **n/a** " + leak,
        "pass" + "word: n/a: " + leak,
    ):
        _assert_flagged(blob, leak)


def test_skipped_value_space_separated_rest() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + "word: null " + leak,
        "pass" + "word: none " + leak,
        "pass" + "word: required " + leak,
        "pass" + "word: <redacted> " + leak,
        "pass" + "word: $VAR " + leak,
    ):
        _assert_flagged(blob, leak)
    for line in (
        "pass" + "word: required min 8 chars",
        "pass" + "word: null see docs",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_table_quoted_markup_and_closer_leftover() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: null | " + leak + " | ok",
        "| pass" + "word | null | " + leak + " rotated |",
        "pass" + "word: [REDACTED:password_assignment], " + leak + " (new)",
        "pass" + "word: null, \"" + leak + " rotated\"",
        "**pass" + "word:** null, " + leak + " rotated",
        "api_" + "key: null, " + leak + " rotated",
        "pass" + "word: null, } " + leak + " rotated",
    ):
        _assert_flagged(blob, leak)


def test_leftover_six_to_eight_digit_token() -> None:
    otp = "482" + "913"
    dummy = Path("<mem>")
    _assert_flagged("pass" + "word: null, " + otp + " rotated", otp)
    for line in (
        "pass" + "word: null, port 5432",
        "pass" + "word: required, min 8 chars",
    ):
        assert findings_from_text(dummy, line) == [], line
