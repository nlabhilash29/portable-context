"""Review #24: leftover on *_pass keys when another line is oversized."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import LINE_SCAN_LIMIT, findings_from_text, redact

_A = "Zq7" + "mKp2x"
_C = "Tr0u" + "b4dor3x"
_D = "987" + "6543"
_PAD = "x" * 21_000


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob[:80], out[:120], secret)
        for finding in findings:
            assert secret not in finding.format(), (blob[:80], finding.format(), secret)
            assert secret not in finding.message, (blob[:80], finding.message, secret)


def _with_pad(line: str) -> str:
    assert len(_PAD) > LINE_SCAN_LIMIT
    return line + "\n" + _PAD


def test_underscore_pass_leftover_with_oversized_sibling() -> None:
    _assert_flagged(_with_pad("DB_" + "PASS=null " + _A), _A)
    _assert_flagged(_with_pad("mysql_" + 'pass: "TBD" ' + _D), _D)
    _assert_flagged(_with_pad("DB_" + "PASS=" + _C + " " + _A), _C, _A)
    _assert_flagged(_with_pad("user-" + "pass: *** \\" + _D), _D)


def test_db_pass_leftover_on_oversized_line() -> None:
    line = "db_" + "pass: null " + ("word " * 5000) + _A
    assert len(line) > LINE_SCAN_LIMIT
    _assert_flagged(_with_pad(line), _A)


def test_pathological_password_line_stays_linear() -> None:
    dummy = Path("<mem>")
    blob = (("pass" + "word:   ") * 16000)[:200_000]
    t0 = time.perf_counter()
    findings_from_text(dummy, blob)
    assert time.perf_counter() - t0 < 2.0
