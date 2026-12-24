"""Review #22: glued digit leftovers, long-line windows, CLI flags, idempotency."""

from __future__ import annotations

import random
import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_B = "Ab9" + "xKp2m"
_C = "Tr0u" + "b4dor3x"
_D = "987" + "6543"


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


def test_glued_digit_leftover_is_credential_like() -> None:
    for blob in (
        "pass" + "word: null \\" + _D,
        "pass" + "word: null /*" + _D,
        "pass" + "word: null //" + _D,
        "pass" + "word: null -" + _D,
        "pass" + "word: null @" + _D,
        "pass" + "word: TBD, :" + _D,
        "pass" + "word: " + _A + " :" + _D,
        "access_" + 'token: "' + _A + '":' + _D,
    ):
        secrets = (_D,) if _A not in blob else (_A, _D)
        _assert_flagged(blob, *secrets)


def test_oversized_line_leftover_uses_whole_line() -> None:
    filler = "word " * 5000
    skipped = "pass" + "word: null " + filler + _A
    live = "pass" + "word: " + _C + " " + filler + _B
    _assert_flagged(skipped, _A)
    _assert_flagged(live, _C, _B)


def test_cli_flag_rest_of_line() -> None:
    dummy = Path("<mem>")
    for blob, secrets in (
        ("cmd --" + "password null " + _A, (_A,)),
        ("cmd --" + "password TBD " + _A, (_A,)),
        ("cmd --" + "password null, " + _A, (_A,)),
        ("cmd --" + "pwd null " + _B, (_B,)),
    ):
        _assert_flagged(blob, *secrets)
    for line in (
        "cmd --" + "password null",
        "cmd --" + "password $PW --verbose",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_redact_rest_of_line_is_idempotent() -> None:
    dummy = Path("<mem>")
    rng = random.Random(22)
    samples = [
        "pass" + "word: null " + _A,
        "pass" + "word: TBD, :" + _D,
        "pass" + "word: null \\" + _D,
        "cmd --" + "password null " + _A,
        "pass" + 'word: "TBD", timeout=30',
        "pass" + "word: null, port 5432",
        "pass" + "word: " + _A + " :" + _D,
        "pass" + "word: null " + ("word " * 200) + _A,
    ]
    for blob in samples:
        out = redact(blob)
        assert redact(out) == out, blob
        if findings_from_text(dummy, blob):
            assert findings_from_text(dummy, out) == [], (blob, out)
    for _ in range(40):
        val = rng.choice(("null", "TBD", '"TBD"', _A, _C))
        glue = rng.choice((" ", ", ", " \\", " :", " @"))
        extra = rng.choice((_A, _D, ""))
        blob = "pass" + "word: " + val + glue + extra
        out = redact(blob)
        assert redact(out) == out, blob


def test_repeated_null_assignment_line_is_linear() -> None:
    dummy = Path("<mem>")
    blob = ("pass" + "word: null " * 20000)[:200_000]
    t0 = time.perf_counter()
    findings_from_text(dummy, blob)
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.5, elapsed
