"""Review #23: CLI option leftovers, windowed cred-start cost, punct/NBSP values."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_D = "987" + "6543"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_cli_option_after_benign_flag_stays_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "cmd --" + "password null --timeout=30",
        "cmd --" + "password null --port=5432",
        "--port=5432",
        "cmd --" + "password null --retries=3",
        "cmd --" + "password $PGPASS --host=db1",
        "curl --" + "password null --max-time=30",
        "psql --" + "password null --dbname=app2",
        "cmd --" + "password null --output=out1.txt",
        "pass" + "word: null @timeout=30",
        "cmd --" + "password null",
        "cmd --" + "password $PW --verbose",
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_cli_flag_leftover_secret_still_flags() -> None:
    for blob, secrets in (
        ("cmd --" + "password null " + _A, (_A,)),
        ("cmd --" + "password TBD " + _A, (_A,)),
        ("cmd --" + "password null, " + _A, (_A,)),
        ("cmd --" + "pwd null " + _A, (_A,)),
        ("cmd --" + "password null --output=" + _A, (_A,)),
    ):
        _assert_flagged(blob, *secrets)


def test_punct_and_unicode_space_after_separator_flags() -> None:
    for blob in (
        "pass" + "word: , " + _A,
        "pass" + "word: ; " + _A,
        "pass" + "word:)" + _A,
        "pass" + "word: (" + _A + ")",
        "pass" + "word:" + "\u00a0" + _A,
        "access_" + "token: " + "\u00a0" + _A,
        "pass" + "word:" + "\u2003" + _A,
    ):
        _assert_flagged(blob, _A)


def test_glued_digit_leftover_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in (
        "pass" + "word: null \\" + _D + ", ",
        "pass" + "word: null -" + _D + " ",
        "pass" + "word: TBD, :" + _D + " ",
    ):
        blob = (unit * 20000)[:200_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, blob)
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0, (unit, elapsed)
        assert _D not in redact(blob[: len(unit) * 2])
