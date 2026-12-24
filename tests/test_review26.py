"""Review #26: dash leftovers, quote-colon idempotency, punct-line cost."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_B = "Ab9" + "xKp2m"
_C = "Tr0u" + "b4dor3x"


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


def test_dash_prefixed_leftover_creds_are_flagged() -> None:
    for blob in (
        "pass" + "word: null -" + _A,
        "cmd --" + "password null -" + _A,
        "pass" + "word: null --" + _A,
        "pass" + "word: null -" + _B,
        "pass" + 'word: null "-' + _A + '"',
        "pass" + "word: null (-" + _A + ")",
        "pass" + "word: $PGPASS -" + _A,
        "pass" + "word: *** -" + _A,
        "pass" + "word: ${PW}-" + _A,
    ):
        _assert_flagged(blob, _A if _A in blob else _B)


def test_benign_cli_options_stay_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "cmd --" + "password null --timeout=30",
        "cmd --" + "password null --port=5432",
        "psql --" + "password null --dbname=app2",
        "cmd --" + "password $PW --verbose",
        "cmd --" + "password null --output=out1.txt",
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_quote_colon_redact_is_idempotent() -> None:
    for blob, secrets in (
        ('"' + "password" + '":`${PW}`]' + _C + "} extra", (_C,)),
        ('"' + "password" + '":`${PW}`] extra', ()),
        ('"' + "password" + '":null' + _A, (_A,)),
        ("'" + "password" + "':null" + _A, (_A,)),
    ):
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        for secret in secrets:
            assert secret not in out, (blob, out, secret)
        if secrets:
            _assert_flagged(blob, *secrets)


def test_punct_placeholder_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in (
        "pass" + "word: , ",
        "pass" + "word: ; ",
    ):
        small = (unit * 20000)[:200_000]
        big = (unit * 40000)[:400_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, small)
        t_small = time.perf_counter() - t0
        t0 = time.perf_counter()
        findings_from_text(dummy, big)
        t_big = time.perf_counter() - t0
        assert t_big < 3.0, (unit, t_big)
        if t_small > 0.05:
            assert t_big / t_small < 2.8, (unit, t_small, t_big)
