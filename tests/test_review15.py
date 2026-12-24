"""Review #15: quoted continuations, comma assign-tail leftover, bare rest."""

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


def test_quoted_backslash_continuation_is_a_value() -> None:
    phrase = "hunter two"
    for blob in (
        "pass" + "word:\\" + "\n" + '"' + phrase + '"',
        "pass" + "word:\\" + "\n" + "'" + phrase + "'",
    ):
        _assert_flagged(blob, phrase)
    dummy = Path("<mem>")
    for line in (
        "Reset your pass" + "word:\\" + "\nOpen Settings and choose Security.",
        "pass" + "word: \\" + "\nnext paragraph",
    ):
        assert findings_from_text(dummy, line) == [], line
    _assert_flagged(
        "- Pass" + "word:\\" + "\n  stored in the vault", "stored in the vault"
    )
    # Accepted tradeoff: unquoted lowercase passphrase after a backslash
    # continuation is not treated as a value (no credential-like token).
    assert findings_from_text(dummy, "pass" + "word:\\" + "\nhunter two") == []


def test_comma_assign_tail_still_scans_credential_like() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + "word: null, new: " + leak,
        "pass" + "word: null, now: " + leak,
        "pass" + "word: null, is: " + leak,
        "pass" + "word: n/a, new: " + leak,
    ):
        _assert_flagged(blob, leak)
    for line in (
        "pass" + "word: null, timeout: 30",
        "pass" + 'word: null, "content-type": json',
    ):
        assert findings_from_text(dummy, line) == [], line


def test_bare_placeholder_ish_rest_is_scanned() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: n/a " + leak,
        "pass" + "word: TBD " + leak,
        "pass" + "word: unknown " + leak,
        "pass" + "word: ? " + leak,
    ):
        _assert_flagged(blob, leak)
