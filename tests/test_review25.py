"""Review #25: window-cut values, Unicode key/flag gaps, leftover-scan skip."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import (
    LINE_OVERLAP,
    LINE_SCAN_LIMIT,
    LINE_WINDOW,
    findings_from_text,
    redact,
)

_A = "Zq7" + "mKp2x"
_LIVE = "Ab9" + "xKp2m"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob[:80]
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob[:80], out[:160], secret)
        for finding in findings:
            assert secret not in finding.format(), (blob[:80], finding.format(), secret)
            assert secret not in finding.message, (blob[:80], finding.message, secret)


def test_cli_option_after_benign_password_stays_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "cmd --" + "password null --timeout=30",
        "--port=5432",
        "psql --" + "password null --dbname=app2",
        "cmd --" + "password $PGPASS --host=db1",
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_punct_start_placeholder_values_flag_rest_of_line() -> None:
    for blob in (
        "pass" + "word: , " + _A,
        "pass" + "word: ; " + _A,
        "pass" + "word:)" + _A,
        "pass" + "word: (" + _A + ")",
    ):
        _assert_flagged(blob, _A)


def test_long_unquoted_value_past_window_is_redacted() -> None:
    pair = "A" + "1"
    val = pair * 800
    blob = "n" * 2599 + " pass" + "word: " + val + " " + "n" * 21_000
    assert len(blob) > LINE_SCAN_LIMIT
    assert LINE_WINDOW < 2599 + 12 + len(val)
    assert len(val) > LINE_OVERLAP
    _assert_flagged(blob, val, val[-32:])
    assert pair * 4 not in redact(blob)


def test_long_quoted_spaced_value_past_window_is_redacted() -> None:
    unit = "A" + "1 "
    val = (unit * 500).strip()
    blob = "n" * 2599 + ' pass' + 'word: "' + val + '" ' + "n" * 21_000
    assert len(blob) > LINE_SCAN_LIMIT
    assert LINE_WINDOW < 2599 + 13 + len(val)
    assert len(val) > LINE_OVERLAP
    _assert_flagged(blob, val, val[-32:])
    assert (unit * 3).strip() not in redact(blob)


def test_unicode_space_between_key_and_separator_flags() -> None:
    for blob in (
        "pass" + "word" + "\u00a0:\u00a0null " + _A,
        "DB_" + "PASS" + "\u00a0=\u00a0null " + _A,
        "cmd --" + "password" + "\u00a0null\u00a0" + _A,
    ):
        _assert_flagged(blob, _A)


def test_repeated_live_password_line_is_linear() -> None:
    dummy = Path("<mem>")
    unit = "pass" + "word: " + _LIVE + " "
    blob = (unit * 12000)[:200_000]
    t0 = time.perf_counter()
    findings_from_text(dummy, blob)
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, elapsed
    assert _LIVE not in redact(blob[: len(unit) * 3])
