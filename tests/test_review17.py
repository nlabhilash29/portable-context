"""Review #17: single-token trail closers, punctuated n/a rest, quotes, ***."""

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


def test_single_leftover_with_spaced_closer() -> None:
    h = "hunter" + "2"
    sw = "sword" + "fish"
    for blob in (
        "pass" + "word: null, " + h + " |",
        "| pass" + "word | null | " + h + " |",
        "pass" + "word: null | " + sw + " |",
        "pass" + "word: null, " + h + " # rotated",
        "pass" + "word: null, " + h + " )",
        "pass" + "word: null, " + h + ' "',
        "pass" + "word: required, " + h + " |",
        "api_" + "key: null, " + h + " |",
        "pass" + "word: n/a, " + h + " |",
        "pass" + "word: TBD, " + h + " |",
    ):
        val = h if h in blob else sw
        _assert_flagged(blob, val)


def test_placeholder_ish_punctuated_rest_and_markup_colon() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: TBD, " + leak + ": rotated",
        "pass" + "word: n/a, " + leak + ":",
        "pass" + "word: ?, " + leak + "= rotated",
        "api_" + "key: unknown, " + leak + ": ok",
        "pass" + "word: **n/a**: " + leak,
        "pass" + "word: `n/a`: " + leak,
    ):
        _assert_flagged(blob, leak)


def test_unquoted_value_then_quote_or_brace_leftover() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + 'word: null "' + leak + '"',
        "pass" + 'word: null "' + leak + '" rotated',
        "pass" + "word: null '" + leak + "'",
        "pass" + 'word: required "' + leak + '"',
        "pass" + 'word: $DB_PASSWORD "' + leak + '"',
        "pass" + 'word: ${PW} "' + leak + '"',
        "**pass" + 'word:** null "' + leak + '"',
        "pass" + "word: null } " + leak,
    ):
        _assert_flagged(blob, leak)
    for line in (
        '{"pass' + 'word": null}',
        "pass" + "word: null # see docs",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_star_placeholder_then_punct_secret() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + "word: ***, " + leak,
        "pass" + "word: ***; " + leak,
        "pass" + "word: ***, rotated to " + leak,
        "| pass" + "word | *** | " + leak + " |",
    ):
        _assert_flagged(blob, leak)
    assert findings_from_text(dummy, "pass" + "word: ***") == []


def test_leftover_after_many_plain_words() -> None:
    leak = "Zq7" + "mKp2x"
    filler = "see " * 20
    _assert_flagged("pass" + "word: null, " + filler + leak, leak)
