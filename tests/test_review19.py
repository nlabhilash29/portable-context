"""Review #19: multi-cred leftover, glued quotes, assign-tail, Unicode ws."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_B = "Ab9" + "xKp2m"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_multi_secret_leftover_redacts_every_cred() -> None:
    dummy = Path("<mem>")
    blobs = (
        "pass" + "word: null, " + _A + " " + _B,
        "pass" + "word: null " + _A + " " + _B,
        "pass" + 'word: "TBD" "' + _A + '" "' + _B + '"',
        "pass" + 'word: "TBD" } ' + _A + " " + _B,
        "pass" + "word: null, rotated to " + _A + " then " + _B,
        "pass" + "word: null, " + _A + ", " + _B,
        "api_" + "key: null, " + _A + " " + _B,
        '{"pass' + 'word": null, "old": "' + _A + '", "new": "' + _B + '"}',
    )
    for blob in blobs:
        _assert_flagged(blob, _A, _B)
        out = redact(blob)
        assert _A not in out and _B not in out, (blob, out)
        for finding in findings_from_text(dummy, blob):
            text = finding.format() + finding.message
            assert _A not in text and _B not in text, (blob, text)


def test_glued_secret_after_quoted_benign() -> None:
    for quoted in ('"TBD"', '"n/a"', '"null"', '"required"', '"?"'):
        for blob in (
            "pass" + "word: " + quoted + _A,
            "pass" + "word:" + quoted + _A,
            "pass" + "word=" + quoted + _A,
            "pass" + "word = " + quoted + _A,
        ):
            _assert_flagged(blob, _A)


def test_comma_assign_tail_stays_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "pass" + 'word: "TBD", timeout=30',
        "pass" + "word: TBD, timeout=30",
        "pass" + "word: n/a, timeout=30",
        "pass" + 'word: "unknown", timeout=30',
        "pass" + 'word: "TBD", port=5432',
        "pass" + 'word: "TBD", retries=3',
        "call(" + 'password="TBD", timeout=30)',
        "pass" + "word: null, timeout=30",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_unicode_whitespace_after_benign() -> None:
    dummy = Path("<mem>")
    nbsp = "\u00a0"
    for line in (
        "pass" + "word: null" + nbsp,
        "pass" + 'word: "TBD"' + nbsp,
        "pass" + 'word: "TBD"' + nbsp + "}",
        "pass" + "word: TBD" + nbsp,
        "pass" + "word: null" + nbsp + "# see docs",
    ):
        assert findings_from_text(dummy, line) == [], repr(line)
    for space in ("\u3000", "\u2007", "\u202f", "\u2009", "\u2003"):
        line = "pass" + "word: null" + space
        assert findings_from_text(dummy, line) == [], repr(line)
    _assert_flagged("pass" + "word: null" + nbsp + _A, _A)


def test_repeated_null_assignment_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in ("pass" + "word: null ", "pass" + "word: null, "):
        blob = (unit * 20000)[:200_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, blob)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5, (unit, elapsed)
