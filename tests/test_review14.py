"""Review #14: leftover closers, leftover extend, excerpts, CRLF, hard-breaks."""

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


def test_leftover_trailing_closers_and_credential_like_words() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + "word: null, " + leak + " rotated",
        "pass" + "word: null. " + leak + " is the new one",
        "pass" + "word: null. " + leak + " (rotated)",
        "pass" + "word: null, rotated to " + leak,
        "pass" + "word: null, " + leak + ",",
        "pass" + "word: null. " + leak + ",",
        "pass" + "word: null, " + leak + ";",
        "(pass" + "word: null, " + leak + ")",
        "pass" + "word: null, " + leak + " }",
        "pass" + "word: null, " + leak + " # rotated",
        "pass" + "word: null, ) " + leak,
    ):
        _assert_flagged(blob, leak)
    for line in (
        "pass" + "word: required, min 8 chars",
        "pass" + "word: null, see docs",
        "pass" + "word: required. Then continue.",
    ):
        assert findings_from_text(dummy, line) == [], line
    # Deliberate fail-closed: leftover prose with a credential-shaped token is flagged.
    mixed = "A1b2" + "C3d4"
    _assert_flagged(
        "pass" + "word: required. Must contain " + mixed + " and symbols",
        mixed,
    )


def test_nonskipped_value_leftover_is_extended() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: n/a, " + leak,
        "pass" + "word: TBD, " + leak,
        "pass" + "word: unknown. " + leak,
        "pwd" + ": n/a; " + leak,
        "sec" + "ret: n/a, " + leak,
        "pass" + "word: ?, " + leak,
    ):
        _assert_flagged(blob, leak)


def test_excerpt_masks_every_span_on_the_line() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: n/a, real one " + leak,
        "pass" + "word: placeholder, " + leak,
    ):
        _assert_flagged(blob, leak)


def test_backslash_continuation_accepts_crlf() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word:\\\r\n" + leak,
        "pass" + "word:\\\r\n  " + leak,
        "api_" + "key:\\\r\n" + leak,
        "sec" + "ret:\\\r\n" + leak,
    ):
        _assert_flagged(blob, leak)


def test_markdown_hard_break_is_not_a_value() -> None:
    dummy = Path("<mem>")
    for line in (
        "Reset your pass" + "word:\\\nOpen Settings and choose Security.",
        "pass" + "word: \\\nnext paragraph",
        "pass" + "word:\\\n\nNext section",
        "pass" + "word:\\\n# comment\nNext section",
    ):
        assert findings_from_text(dummy, line) == [], line
    _assert_flagged("- Pass" + "word:\\\n  stored in the vault", "stored in the vault")
